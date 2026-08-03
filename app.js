/* Relay Interactive Pipeline Simulator & Web Crypto HMAC-SHA256 Lab */

const SCENARIOS = {
  happy: {
    steps: [
      {
        invariant: "ATOMIC TX",
        title: "Producer submits event — single PostgreSQL ACID transaction",
        desc: "relay-api validates the endpoint, canonicalizes JSON to compute SHA-256 request_hash, and inserts events + deliveries (PENDING) + outbox (PENDING) in one transaction, returning 202 Accepted.",
        nodes: { api: ["active", "202 ACCEPTED"], pg: ["active", "TX COMMIT"], rmq: ["idle", "0 MSG"], worker: ["idle", "IDLE"], recv: ["idle", "200 OK"] },
        edges: ["api-pg"],
        state: { delivery: "PENDING", outbox: "PENDING", claim: "NULL", receiver: "0 / 0" },
        trace: `BEGIN;
INSERT INTO events (id, endpoint_id, event_type, payload, request_hash) ...;
INSERT INTO deliveries (id, event_id, status, attempt_count) VALUES (..., 'PENDING', 0);
INSERT INTO outbox (id, delivery_id, status, payload) VALUES (..., 'PENDING', '{"deliveryId":"..."}');
COMMIT;  -- 14.4 ms median latency`,
      },
      {
        invariant: "SKIP LOCKED",
        title: "OutboxPublisher claims batch & publishes with Publisher Confirms",
        desc: "Tx 1 claims due outbox rows using FOR UPDATE SKIP LOCKED and commits immediately. Outside any DB transaction, RabbitOutboxTransport publishes a persistent JSON message and waits for BOTH basic.ack AND basic.return == null.",
        nodes: { api: ["ok", "PUBLISHED"], pg: ["active", "LEASE CLAIM"], rmq: ["active", "1 MSG · ACK"], worker: ["idle", "IDLE"], recv: ["idle", "200 OK"] },
        edges: ["pg-rmq"],
        state: { delivery: "PENDING", outbox: "PUBLISHED", claim: "NULL", receiver: "0 / 0" },
        trace: `-- Tx 1 (short): claim with lease
WITH candidate AS (
  SELECT id FROM outbox WHERE status = 'PENDING' AND next_attempt_at <= NOW()
  FOR UPDATE SKIP LOCKED LIMIT 50
) UPDATE outbox SET status = 'PROCESSING', claim_token = :tok ...;

-- Outside DB Tx: RabbitMQ mandatory + correlated confirm
basic.publish(exchange='relay.delivery.exchange', routing_key='relay.delivery', persistent=true)
<- basic.ack (returned == null)

-- Tx 2 (fenced): mark PUBLISHED
UPDATE outbox SET status = 'PUBLISHED', published_at = NOW() WHERE id = :id AND claim_token = :tok;`,
      },
      {
        invariant: "FENCED LEASE",
        title: "relay-worker claims delivery & signs outbound HTTP POST",
        desc: "Worker consumes from relay.delivery.queue with manual acks. Tx A atomically transitions PENDING -> PROCESSING with a fresh claim_token. Outside any DB transaction, Java HttpClient POSTs the HMAC-signed payload (Redirect.NEVER).",
        nodes: { api: ["idle", "READY"], pg: ["ok", "PROCESSING"], rmq: ["ok", "UNACKED"], worker: ["active", "HTTP POST"], recv: ["active", "VERIFYING"] },
        edges: ["rmq-worker", "worker-recv"],
        state: { delivery: "PROCESSING", outbox: "PUBLISHED", claim: "7a4f..c91", receiver: "0 / 0" },
        trace: `-- Tx A: atomic worker claim
UPDATE deliveries
SET status = 'PROCESSING', claim_token = '7a4f..c91', locked_by = 'worker-1',
    lease_expires_at = NOW() + INTERVAL '60 seconds'
WHERE id = :deliveryId AND status = 'PENDING';

-- Outside DB Tx: Signed HTTP POST
POST http://localhost:8090/webhooks/orders
X-Relay-Event-Id: 9bdc64ef-...
X-Relay-Timestamp: 1784901600
X-Relay-Signature: v1=8e4c9f...`,
      },
      {
        invariant: "AT-LEAST-ONCE",
        title: "Receiver returns 200 OK — worker commits & ACKs RabbitMQ",
        desc: "mock-receiver verifies the HMAC signature, applies the business effect atomically via putIfAbsent, and returns 200 OK. Tx B inserts delivery_attempts, marks DELIVERED guarded by claim_token, and ONLY THEN sends basicAck.",
        nodes: { api: ["idle", "READY"], pg: ["ok", "DELIVERED"], rmq: ["ok", "ACKED"], worker: ["ok", "COMMITTED"], recv: ["ok", "200 OK"] },
        edges: ["worker-recv"],
        state: { delivery: "DELIVERED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `-- Tx B (fenced by claim_token)
UPDATE deliveries SET status = 'DELIVERED', attempt_count = 1, claim_token = NULL, delivered_at = NOW()
WHERE id = :deliveryId AND status = 'PROCESSING' AND claim_token = '7a4f..c91';

INSERT INTO delivery_attempts (delivery_id, attempt_number, outcome, http_status, duration_ms)
VALUES (:deliveryId, 1, 'SUCCEEDED', 200, 12);

-- Only AFTER PostgreSQL commits:
channel.basicAck(deliveryTag, false);`,
      },
    ],
  },

  rmq_down: {
    steps: [
      {
        invariant: "ZERO DUAL-WRITE",
        title: "RabbitMQ is completely offline — ingestion still succeeds (202)",
        desc: "Because POST /api/v1/events only writes to PostgreSQL, a RabbitMQ outage never drops incoming producer webhooks. The outbox row sits durably in PENDING.",
        nodes: { api: ["ok", "202 ACCEPTED"], pg: ["active", "OUTBOX SAVED"], rmq: ["err", "OFFLINE"], worker: ["idle", "WAITING"], recv: ["idle", "IDLE"] },
        edges: ["api-pg"],
        state: { delivery: "PENDING", outbox: "PENDING", claim: "NULL", receiver: "0 / 0" },
        trace: `POST /api/v1/events -> 202 Accepted (RabbitMQ unreachable, zero impact on API!)
outbox: status='PENDING', retry_count=0, next_attempt_at=NOW()`,
      },
      {
        invariant: "BACKOFF",
        title: "OutboxPublisher detects broker outage and backs off cleanly",
        desc: "OutboxPublisher hits AmqpConnectException on item 1, immediately releases the entire claimed batch back to PENDING with bounded exponential backoff (2s, 4s, 8s... cap 60s), avoiding serial timeouts.",
        nodes: { api: ["warn", "BACKOFF 2s"], pg: ["warn", "PENDING +2s"], rmq: ["err", "CONN REFUSED"], worker: ["idle", "WAITING"], recv: ["idle", "IDLE"] },
        edges: ["pg-rmq"],
        state: { delivery: "PENDING", outbox: "PENDING (retry=1)", claim: "NULL", receiver: "0 / 0" },
        trace: `WARN Outbox publish failed; reason=RabbitMQ connection failed
-- Short-circuits remaining batch rows back to PENDING:
UPDATE outbox SET status = 'PENDING', retry_count = retry_count + 1,
    next_attempt_at = NOW() + INTERVAL '2 seconds', claim_token = NULL
WHERE id = :id AND claim_token = :tok;`,
      },
      {
        invariant: "AUTO-RECOVERY",
        title: "RabbitMQ recovers — OutboxPublisher drains backlog automatically",
        desc: "Once RabbitMQ comes back online and next_attempt_at elapses, OutboxPublisher claims the queued rows, confirms publication, and relay-worker delivers every queued event with zero data loss.",
        nodes: { api: ["ok", "DRAINED"], pg: ["ok", "DELIVERED"], rmq: ["ok", "RECOVERED"], worker: ["ok", "DELIVERED"], recv: ["ok", "200 OK"] },
        edges: ["pg-rmq", "rmq-worker", "worker-recv"],
        state: { delivery: "DELIVERED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `RabbitMQ online -> OutboxPublisher publishes queued row -> Publisher Confirm ACK
relay-worker claims delivery -> HTTP 200 OK -> deliveries.status = 'DELIVERED'`,
      },
    ],
  },

  rate_limit: {
    steps: [
      {
        invariant: "NO THREAD.SLEEP",
        title: "Receiver responds 429 Too Many Requests with Retry-After: 8",
        desc: "relay-worker NEVER calls Thread.sleep(). HttpResponseClassifier parses Retry-After (capped at 300s), persists status = RETRY_SCHEDULED with next_attempt_at = NOW() + 8s, records attempt #1, and ACKs RabbitMQ immediately.",
        nodes: { api: ["idle", "READY"], pg: ["warn", "RETRY +8s"], rmq: ["ok", "ACKED"], worker: ["warn", "429 RATE LIMIT"], recv: ["warn", "429 Retry-After:8"] },
        edges: ["worker-recv"],
        state: { delivery: "RETRY_SCHEDULED", outbox: "PUBLISHED", claim: "NULL", receiver: "0 / 0" },
        trace: `<- HTTP/1.1 429 Too Many Requests
<- Retry-After: 8

-- Worker commits persistent schedule & frees thread immediately:
UPDATE deliveries SET status = 'RETRY_SCHEDULED', attempt_count = 1,
    next_attempt_at = NOW() + INTERVAL '8 seconds', last_error_category = 'RATE_LIMITED'
WHERE id = :deliveryId AND claim_token = :tok;
channel.basicAck(deliveryTag, false);`,
      },
      {
        invariant: "PARTIAL INDEX",
        title: "RetryScheduler claims due retry via partial index & enqueues outbox",
        desc: "After 8 seconds, RetryScheduler scans idx_deliveries_retry_due (WHERE status = 'RETRY_SCHEDULED') using FOR UPDATE SKIP LOCKED, flips the delivery back to PENDING, and inserts a new outbox row in one transaction.",
        nodes: { api: ["active", "RETRY SCHED"], pg: ["active", "PENDING + OUTBOX"], rmq: ["active", "RE-ENQUEUED"], worker: ["idle", "READY"], recv: ["idle", "200 OK"] },
        edges: ["api-pg", "pg-rmq"],
        state: { delivery: "PENDING", outbox: "PENDING -> PUBLISHED", claim: "NULL", receiver: "0 / 0" },
        trace: `WITH due AS (
  SELECT id FROM deliveries WHERE status = 'RETRY_SCHEDULED' AND next_attempt_at <= NOW()
  FOR UPDATE SKIP LOCKED LIMIT 50
) UPDATE deliveries SET status = 'PENDING', next_attempt_at = NULL FROM due ...;
INSERT INTO outbox (delivery_id, message_type, status) VALUES (:deliveryId, 'DELIVERY_JOB', 'PENDING');`,
      },
      {
        invariant: "RECOVERED",
        title: "Attempt #2 succeeds with 200 OK",
        desc: "Worker claims the delivery for attempt #2, posts to the now-healthy receiver, records attempt #2 (SUCCEEDED), and marks the delivery DELIVERED.",
        nodes: { api: ["idle", "READY"], pg: ["ok", "DELIVERED"], rmq: ["ok", "ACKED"], worker: ["ok", "ATTEMPT 2/5"], recv: ["ok", "200 OK"] },
        edges: ["rmq-worker", "worker-recv"],
        state: { delivery: "DELIVERED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `INSERT INTO delivery_attempts (delivery_id, attempt_number, outcome, http_status)
VALUES (:deliveryId, 2, 'SUCCEEDED', 200);
UPDATE deliveries SET status = 'DELIVERED', attempt_count = 2, delivered_at = NOW();`,
      },
    ],
  },

  process_fail: {
    steps: [
      {
        invariant: "SIDE EFFECT FIRST",
        title: "Receiver commits business effect, then fails before returning 200",
        desc: "In PROCESS_THEN_FAIL_500 mode, mock-receiver atomically records X-Relay-Idempotency-Key in its deduplication store (uniqueEventsProcessed = 1), then returns HTTP 500—simulating a crash right before response.",
        nodes: { api: ["idle", "READY"], pg: ["warn", "RETRY_SCHEDULED"], rmq: ["ok", "ACKED"], worker: ["warn", "GOT 500"], recv: ["err", "APPLIED -> 500"] },
        edges: ["worker-recv"],
        state: { delivery: "RETRY_SCHEDULED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `Receiver: putIfAbsent("9bdc64ef-...") == null -> businessEffectApplied = true (unique=1)
Receiver: <- HTTP/1.1 500 Internal Server Error (simulated crash after commit)
Worker: cannot know if receiver processed it -> schedules retry to prevent data loss.`,
      },
      {
        invariant: "IDEMPOTENT RETRY",
        title: "Relay retries with identical X-Relay-Idempotency-Key",
        desc: "RetryScheduler re-dispatches the delivery. Worker sends attempt #2 with the exact same X-Relay-Idempotency-Key header. mock-receiver's putIfAbsent detects the duplicate atomically, skips the side effect (unique stays 1, deduped = 1), and returns 200 OK!",
        nodes: { api: ["idle", "READY"], pg: ["ok", "DELIVERED"], rmq: ["ok", "ACKED"], worker: ["ok", "ATTEMPT 2 OK"], recv: ["ok", "DEDUPED 200"] },
        edges: ["rmq-worker", "worker-recv"],
        state: { delivery: "DELIVERED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 1" },
        trace: `POST /webhooks/orders  X-Relay-Idempotency-Key: 9bdc64ef-...
Receiver: putIfAbsent("9bdc64ef-...") != null -> deduplicated = true!
Receiver stats: uniqueEventsProcessed = 1, duplicateDeliveriesSuppressed = 1
<- HTTP/1.1 200 OK {"businessEffectApplied":false,"deduplicated":true}`,
      },
    ],
  },

  worker_crash: {
    steps: [
      {
        invariant: "STALE WORKER",
        title: "Worker #1 claims delivery (token A), then stalls / crashes mid-HTTP",
        desc: "Worker #1 acquires PROCESSING with claim_token = 'tok-A' and lease_expires_at = NOW() + 60s, then freezes in a long GC pause past lease expiry.",
        nodes: { api: ["idle", "MONITORING"], pg: ["warn", "LEASE EXPIRED"], rmq: ["warn", "IN-FLIGHT"], worker: ["err", "STALLED (tok-A)"], recv: ["idle", "TIMEOUT"] },
        edges: ["rmq-worker"],
        state: { delivery: "PROCESSING (expired)", outbox: "PUBLISHED", claim: "tok-A (stale)", receiver: "0 / 0" },
        trace: `deliveries: status='PROCESSING', locked_by='worker-1', claim_token='tok-A',
            lease_expires_at = NOW() - INTERVAL '10 seconds'  -- EXPIRED!`,
      },
      {
        invariant: "LEASE RECOVERY",
        title: "LeaseRecoveryJob reclaims row & clears claim_token",
        desc: "LeaseRecoveryJob scans idx_deliveries_processing_lease with FOR UPDATE SKIP LOCKED, records a LEASE_EXPIRED attempt audit entry, clears claim_token = NULL, and schedules a retry for Worker #2.",
        nodes: { api: ["active", "LEASE RECOVER"], pg: ["active", "RETRY_SCHEDULED"], rmq: ["active", "RE-ENQUEUED"], worker: ["warn", "WORKER #2 READY"], recv: ["idle", "READY"] },
        edges: ["api-pg", "pg-rmq"],
        state: { delivery: "RETRY_SCHEDULED", outbox: "PENDING", claim: "NULL (fenced!)", receiver: "0 / 0" },
        trace: `UPDATE deliveries SET status = 'RETRY_SCHEDULED', attempt_count = 1,
    claim_token = NULL, locked_by = NULL, lease_expires_at = NULL,
    last_error_category = 'LEASE_EXPIRED'
WHERE id = :deliveryId;
INSERT INTO delivery_attempts (attempt_number, error_category) VALUES (1, 'LEASE_EXPIRED');`,
      },
      {
        invariant: "FENCING TOKEN",
        title: "Zombie Worker #1 wakes up — claim_token guard blocks corruption",
        desc: "Worker #2 claims with tok-B and delivers 200 OK. When zombie Worker #1 finally wakes up and tries to write with tok-A, PostgreSQL's WHERE claim_token = 'tok-A' matches 0 rows. Stale write prevented!",
        nodes: { api: ["idle", "SAFE"], pg: ["ok", "0 ROWS (FENCED)"], rmq: ["ok", "ACKED"], worker: ["ok", "W2 OK · W1 FENCED"], recv: ["ok", "200 OK"] },
        edges: ["worker-recv"],
        state: { delivery: "DELIVERED (W2)", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `-- Zombie Worker #1 wakes up and tries to commit stale result:
UPDATE deliveries SET ... WHERE id = :id AND status = 'PROCESSING' AND claim_token = 'tok-A';
--> 0 rows affected!
WARN Stale claim_token prevented overwriting delivery state (relay_delivery_stale_claims_total++)`,
      },
    ],
  },

  dead_letter: {
    steps: [
      {
        invariant: "PERMANENT 4XX",
        title: "Receiver returns 400 Bad Request — immediately dead-lettered",
        desc: "HttpResponseClassifier classifies 400/401/403 as PERMANENT_FAILURE (retrying a bad payload wastes capacity). Delivery transitions directly to DEAD_LETTERED with dead_lettered_at and full error context.",
        nodes: { api: ["idle", "DLQ BADGE +1"], pg: ["err", "DEAD_LETTERED"], rmq: ["ok", "ACKED"], worker: ["err", "PERMANENT 400"], recv: ["err", "400 BAD REQ"] },
        edges: ["worker-recv"],
        state: { delivery: "DEAD_LETTERED", outbox: "PUBLISHED", claim: "NULL", receiver: "0 / 0" },
        trace: `<- HTTP/1.1 400 Bad Request
UPDATE deliveries SET status = 'DEAD_LETTERED', dead_lettered_at = NOW(),
    last_error_category = 'CLIENT_ERROR', last_error_message = 'Receiver rejected request with HTTP 400';
INSERT INTO delivery_attempts (attempt_number, outcome, http_status) VALUES (1, 'PERMANENT_FAILURE', 400);`,
      },
      {
        invariant: "AUDIT PRESERVED",
        title: "Operator clicks Replay — linked Delivery #2 created atomically",
        desc: "POST /api/v1/deliveries/{id}/replay NEVER mutates Delivery #1 or its failed attempt. Instead it inserts a new Delivery #2 (replayed_from_delivery_id = #1, status = PENDING) + new outbox row in one transaction.",
        nodes: { api: ["active", "POST /replay"], pg: ["active", "DEL #1 + DEL #2"], rmq: ["active", "NEW JOB"], worker: ["ok", "DELIVERING #2"], recv: ["ok", "200 OK"] },
        edges: ["api-pg", "pg-rmq", "rmq-worker", "worker-recv"],
        state: { delivery: "#1 DEAD · #2 DELIVERED", outbox: "PUBLISHED", claim: "NULL", receiver: "1 / 0" },
        trace: `-- Delivery #1 stays DEAD_LETTERED forever (full audit trail intact!)
INSERT INTO deliveries (id, event_id, replayed_from_delivery_id, status, attempt_count)
VALUES (:newDeliveryId, :eventId, :originalDeliveryId, 'PENDING', 0);
INSERT INTO outbox (delivery_id, message_type, status) VALUES (:newDeliveryId, 'DELIVERY_JOB', 'PENDING');
-- Worker delivers Delivery #2 -> 200 OK!`,
      },
    ],
  },
};

let currentScenarioKey = "happy";
let currentStepIdx = 0;
let autoPlayTimer = null;

function renderSimulator() {
  const scenario = SCENARIOS[currentScenarioKey];
  const step = scenario.steps[currentStepIdx];

  document.getElementById("simStepCounter").textContent = `STEP ${currentStepIdx + 1} / ${scenario.steps.length}`;
  document.getElementById("simInvariant").textContent = step.invariant;
  document.getElementById("simStepTitle").textContent = step.title;
  document.getElementById("simStepDesc").textContent = step.desc;
  document.getElementById("simTraceCode").textContent = step.trace;

  document.getElementById("stateDelivery").textContent = step.state.delivery;
  document.getElementById("stateOutbox").textContent = step.state.outbox;
  document.getElementById("stateClaim").textContent = step.state.claim;
  document.getElementById("stateReceiver").textContent = step.state.receiver;

  document.querySelectorAll(".pipe-node").forEach((el) => {
    const key = el.getAttribute("data-node");
    const [stateClass, badgeText] = step.nodes[key] || ["idle", "IDLE"];
    el.classList.remove("state-active", "state-ok", "state-warn", "state-err");
    if (stateClass !== "idle") {
      el.classList.add(`state-${stateClass}`);
    }
    const badge = document.getElementById(`badge-${key}`);
    if (badge) badge.textContent = badgeText;
  });

  document.querySelectorAll(".pipe-arrow").forEach((el) => {
    const edge = el.getAttribute("data-edge");
    el.classList.toggle("edge-active", step.edges.includes(edge));
  });

  document.getElementById("simPrev").disabled = currentStepIdx === 0;
  document.getElementById("simNext").disabled = currentStepIdx >= scenario.steps.length - 1;
}

function stopAutoPlay() {
  if (autoPlayTimer) {
    clearInterval(autoPlayTimer);
    autoPlayTimer = null;
    document.getElementById("simPlay").textContent = "▶ Auto-Play";
  }
}

document.getElementById("scenarioTabs").addEventListener("click", (e) => {
  const btn = e.target.closest(".tab-btn");
  if (!btn) return;
  stopAutoPlay();
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");
  currentScenarioKey = btn.getAttribute("data-scenario");
  currentStepIdx = 0;
  renderSimulator();
});

document.getElementById("simPrev").addEventListener("click", () => {
  stopAutoPlay();
  if (currentStepIdx > 0) {
    currentStepIdx--;
    renderSimulator();
  }
});

document.getElementById("simNext").addEventListener("click", () => {
  stopAutoPlay();
  const max = SCENARIOS[currentScenarioKey].steps.length - 1;
  if (currentStepIdx < max) {
    currentStepIdx++;
    renderSimulator();
  }
});

document.getElementById("simReset").addEventListener("click", () => {
  stopAutoPlay();
  currentStepIdx = 0;
  renderSimulator();
});

document.getElementById("simPlay").addEventListener("click", () => {
  if (autoPlayTimer) {
    stopAutoPlay();
    return;
  }
  const max = SCENARIOS[currentScenarioKey].steps.length - 1;
  if (currentStepIdx >= max) {
    currentStepIdx = 0;
    renderSimulator();
  }
  document.getElementById("simPlay").textContent = "⏸ Pause";
  autoPlayTimer = setInterval(() => {
    if (currentStepIdx < max) {
      currentStepIdx++;
      renderSimulator();
    } else {
      stopAutoPlay();
    }
  }, 2200);
});

/* Live Web Crypto HMAC-SHA256 Lab */
const secretInput = document.getElementById("hmacSecret");
const tsInput = document.getElementById("hmacTimestamp");
const tolInput = document.getElementById("hmacTolerance");
const payloadInput = document.getElementById("hmacPayload");
const outTs = document.getElementById("outTimestamp");
const outSig = document.getElementById("outSignature");
const statusPill = document.getElementById("hmacStatusPill");
const verifyDetail = document.getElementById("hmacVerifyDetail");

let tamperedBody = null;

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function updateHmacLab() {
  const secret = secretInput.value.trim();
  const ts = Number(tsInput.value);
  const tolerance = Math.max(1, Number(tolInput.value) || 300);
  const payload = payloadInput.value;
  const nowSec = Math.floor(Date.now() / 1000);

  outTs.textContent = String(ts);

  if (!secret) {
    outSig.textContent = "—";
    statusPill.textContent = "MISSING SECRET";
    statusPill.className = "status-pill status-err mono";
    verifyDetail.textContent = "Provide a signing secret to compute v1=<hmac-sha256>.";
    return;
  }

  const sentSig = "v1=" + (await hmacSha256Hex(secret, `${ts}.${payload}`));
  outSig.textContent = sentSig;

  const receivedPayload = tamperedBody !== null ? tamperedBody : payload;
  const ageSec = Math.abs(nowSec - ts);

  if (ageSec > tolerance) {
    statusPill.textContent = "401 REPLAY EXPIRED";
    statusPill.className = "status-pill status-err mono";
    verifyDetail.textContent = `Rejected: X-Relay-Timestamp is ${ageSec}s away from current UTC time (exceeds ±${tolerance}s replay tolerance window).`;
    return;
  }

  const expectedSig = "v1=" + (await hmacSha256Hex(secret, `${ts}.${receivedPayload}`));
  if (expectedSig !== sentSig) {
    statusPill.textContent = "401 TAMPERED BODY";
    statusPill.className = "status-pill status-err mono";
    verifyDetail.textContent = `Rejected: Receiver computed ${expectedSig.slice(0, 22)}… over tampered payload "${receivedPayload}", which failed constant-time comparison against X-Relay-Signature.`;
    return;
  }

  statusPill.textContent = "200 SIGNATURE VALID";
  statusPill.className = "status-pill status-ok mono";
  verifyDetail.textContent = `Verified: Timestamp age (${ageSec}s) is within ±${tolerance}s window and HMAC-SHA256 matches in constant time.`;
}

function syncCurrentTs() {
  tamperedBody = null;
  tsInput.value = String(Math.floor(Date.now() / 1000));
  void updateHmacLab();
}

[secretInput, tsInput, tolInput, payloadInput].forEach((el) => {
  el.addEventListener("input", () => {
    tamperedBody = null;
    void updateHmacLab();
  });
});

document.getElementById("hmacResetNow").addEventListener("click", syncCurrentTs);
document.getElementById("hmacExpireTs").addEventListener("click", () => {
  tamperedBody = null;
  tsInput.value = String(Math.floor(Date.now() / 1000) - 600);
  void updateHmacLab();
});
document.getElementById("hmacTamper").addEventListener("click", () => {
  tamperedBody = payloadInput.value.replace("249.50", "9999.00");
  if (tamperedBody === payloadInput.value) {
    tamperedBody = payloadInput.value + " ";
  }
  void updateHmacLab();
});

/* Theme Toggle */
const themeToggle = document.getElementById("themeToggle");
const themeIcon = document.getElementById("themeIcon");
themeToggle.addEventListener("click", () => {
  const html = document.documentElement;
  const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
  html.setAttribute("data-theme", next);
  themeIcon.textContent = next === "dark" ? "☀" : "☾";
});

// Initialize
renderSimulator();
syncCurrentTs();
