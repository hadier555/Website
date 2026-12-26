// Game Master — Ultimate 8 Ball Pool
// Authoritative Cloudflare Worker + Durable Object Live Match Server
// Matches Android app physics & rules 1:1 (PoolConstants, PoolPhysicsEngine, PoolRulesEngine)

export interface Env {
  POOL_ROOMS: DurableObjectNamespace;
  FIREBASE_PROJECT_ID: string;
  FIRESTORE_DATABASE_ID?: string;
  // Optional: set via `wrangler secret put MATCH_CALLBACK_SECRET` if calling a Cloud Function/backend
  // to credit coins/XP securely after verified match completion.
  MATCH_CALLBACK_URL?: string;
  MATCH_CALLBACK_SECRET?: string;
  // Optional: set to "true" only for local testing without Firebase tokens. Keep "false" in production!
  ALLOW_DEV_AUTH?: string;
}

// ============================================================================
// 1. EXACT PHYSICS & TABLE CONSTANTS (Synced with Android PoolConstants.kt)
// ============================================================================

const TABLE_W = 2.0;
const TABLE_H = 1.0;
const BALL_RADIUS = 0.0285;
const HEADSTRING_X = 0.50;
const FOOTSPOT_X = 1.48;
const FOOTSPOT_Y = 0.50;
const CORNER_POCKET_RADIUS = 0.062;
const SIDE_POCKET_RADIUS = 0.056;

const POCKETS: ReadonlyArray<{ x: number; y: number }> = [
  { x: 0.015, y: 0.015 },   // Top-left corner
  { x: 1.000, y: -0.004 },  // Top-center side
  { x: 1.985, y: 0.015 },   // Top-right corner
  { x: 0.015, y: 0.985 },   // Bottom-left corner
  { x: 1.000, y: 1.004 },   // Bottom-center side
  { x: 1.985, y: 0.985 },   // Bottom-right corner
];

const SUB_STEPS = 8;
const MAX_SHOT_SPEED = 2.75;
const MIN_SHOT_SPEED = 0.22;
const BALL_RESTITUTION = 0.94;
const CUSHION_RESTITUTION = 0.80;
const LINEAR_FRICTION = 0.58;
const VELOCITY_DRAG = 0.28;
const STOP_THRESHOLD = 0.012;
const SPIN_DECAY = 1.8;
const TURN_DURATION_MS = 30_000;
const SIMULATION_TICK_MS = 33; // ~30 Hz server broadcast (client interpolates smoothly at 60+ fps)
const MAX_SHOT_SIM_SECONDS = 12.0;

function pocketRadius(index: number): number {
  return index === 1 || index === 4 ? SIDE_POCKET_RADIUS : CORNER_POCKET_RADIUS;
}

// ============================================================================
// 2. DATA MODELS
// ============================================================================

type BallGroup = "NONE" | "SOLIDS" | "STRIPES";
type MatchPhase =
  | "WAITING"
  | "AIMING"
  | "BALL_IN_HAND"
  | "BALLS_MOVING"
  | "GAME_OVER";

interface PoolBall {
  number: number; // 0 = cue ball, 1..7 = solids, 8 = eight ball, 9..15 = stripes
  x: number;
  y: number;
  vx: number;
  vy: number;
  spinX: number;
  spinY: number;
  rollAngle: number;
  pocketed: boolean;
}

interface PlayerSlot {
  uid: string;
  name: string;
  avatarId: string;
  cueId: string;
  level: number;
  connected: boolean;
  lastSeenMs: number;
  group: BallGroup;
  ballsPocketed: number;
  shotsTaken: number;
}

interface RoomState {
  roomId: string;
  stakeCoins: number;
  phase: MatchPhase;
  host: PlayerSlot | null;
  guest: PlayerSlot | null;
  turnUid: string | null;
  isBreakShot: boolean;
  turnDeadlineMs: number;
  shotSeq: number;
  balls: PoolBall[];
  pocketedOrder: number[];
  aimAngleRad: number;
  aimPower: number;
  spinX: number;
  spinY: number;
  winnerUid: string | null;
  statusBanner: string | null;
  foulBanner: string | null;
  createdAtMs: number;
  finishedAtMs: number | null;
  resultReported: boolean;
}

interface TurnEventResult {
  pocketedNumbers: number[];
  scratched: boolean;
  firstHitBallNumber: number | null;
  hitCushionAfterContact: boolean;
}

interface PhysicsEvents {
  ballHits: Array<{ x: number; y: number; speed: number }>;
  cushionHits: Array<{ x: number; y: number; speed: number }>;
  pocketed: Array<{ number: number; px: number; py: number }>;
  firstHitBallNumber: number | null;
  hitCushionAfterContact: boolean;
  anyMoving: boolean;
}

interface ClientMessage {
  type:
    | "JOIN_INFO"
    | "AIM_UPDATE"
    | "SPIN_UPDATE"
    | "PLACE_CUE_BALL"
    | "CONFIRM_BALL_PLACEMENT"
    | "SHOOT"
    | "REACTION"
    | "FORFEIT"
    | "REQUEST_REMATCH"
    | "PING";
  name?: string;
  avatarId?: string;
  cueId?: string;
  level?: number;
  stakeCoins?: number;
  angleRad?: number;
  power?: number;
  spinX?: number;
  spinY?: number;
  x?: number;
  y?: number;
  emoji?: string;
  preset?: string;
}

// ============================================================================
// 3. FIREBASE JWT AUTH VERIFICATION (Zero dependencies, Web Crypto RS256)
// ============================================================================

interface JwkKey {
  kid: string;
  kty: string;
  alg?: string;
  n: string;
  e: string;
}

let cachedJwks: { keys: JwkKey[]; expiresAtMs: number } | null = null;

function base64UrlToUint8Array(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeJwtPart<T>(part: string): T {
  const bytes = base64UrlToUint8Array(part);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

async function getFirebasePublicKey(kid: string): Promise<CryptoKey | null> {
  const now = Date.now();
  if (!cachedJwks || now >= cachedJwks.expiresAtMs) {
    const resp = await fetch(
      "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as { keys: JwkKey[] };
    const cacheControl = resp.headers.get("cache-control") ?? "";
    const maxAgeMatch = /max-age=(\d+)/.exec(cacheControl);
    const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600_000;
    cachedJwks = { keys: data.keys ?? [], expiresAtMs: now + maxAgeMs };
  }
  const jwk = cachedJwks.keys.find((k) => k.kid === kid);
  if (!jwk) return null;
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
}

interface VerifiedUser {
  uid: string;
  name: string;
}

async function verifyFirebaseIdToken(
  token: string,
  projectId: string
): Promise<VerifiedUser | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const header = decodeJwtPart<{ kid?: string; alg?: string }>(parts[0]);
    const payload = decodeJwtPart<{
      iss?: string;
      aud?: string;
      sub?: string;
      exp?: number;
      iat?: number;
      name?: string;
      email?: string;
    }>(parts[1]);

    if (header.alg !== "RS256" || !header.kid) return null;
    const nowSec = Math.floor(Date.now() / 1000);
    if (!payload.sub || !payload.exp || payload.exp <= nowSec) return null;
    if (payload.iat && payload.iat > nowSec + 60) return null;
    if (payload.aud !== projectId) return null;
    if (payload.iss !== `https://securetoken.google.com/${projectId}`) return null;

    const publicKey = await getFirebasePublicKey(header.kid);
    if (!publicKey) return null;

    const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const signature = base64UrlToUint8Array(parts[2]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signedData);
    if (!ok) return null;

    const fallbackName = payload.email ? payload.email.split("@")[0] : "Player";
    return {
      uid: payload.sub,
      name: (payload.name || fallbackName).slice(0, 24),
    };
  } catch {
    return null;
  }
}

// ============================================================================
// 4. AUTHORITATIVE PHYSICS ENGINE (Exact port of PoolPhysicsEngine.kt)
// ============================================================================

function clamp(v: number, min: number, max: number): number {
  return v < min ? min : v > max ? max : v;
}

function isFiniteNum(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

function ballSpeed(b: PoolBall): number {
  return Math.hypot(b.vx, b.vy);
}

function createStandardRack(): PoolBall[] {
  const r = BALL_RADIUS * 1.035;
  const rowDx = r * Math.sqrt(3);
  const rackOrder = [1, 9, 2, 10, 8, 3, 11, 4, 12, 5, 6, 13, 7, 14, 15];

  const balls: PoolBall[] = [
    {
      number: 0,
      x: HEADSTRING_X - 0.04,
      y: 0.50,
      vx: 0,
      vy: 0,
      spinX: 0,
      spinY: 0,
      rollAngle: 0,
      pocketed: false,
    },
  ];

  let slot = 0;
  for (let row = 0; row < 5; row++) {
    const count = row + 1;
    const startY = FOOTSPOT_Y - (count - 1) * r;
    const x = FOOTSPOT_X + row * rowDx;
    for (let col = 0; col < count; col++) {
      balls.push({
        number: rackOrder[slot++],
        x,
        y: startY + col * 2 * r,
        vx: 0,
        vy: 0,
        spinX: 0,
        spinY: 0,
        rollAngle: 0,
        pocketed: false,
      });
    }
  }
  return balls;
}

function isBallPlacementClear(
  balls: PoolBall[],
  x: number,
  y: number,
  behindHeadstring: boolean
): boolean {
  const r = BALL_RADIUS;
  const maxX = behindHeadstring ? HEADSTRING_X - r : TABLE_W - r;
  if (x < r || x > maxX || y < r || y > TABLE_H - r) return false;
  const minDist = r * 2.04;
  for (const b of balls) {
    if (b.number === 0 || b.pocketed) continue;
    if (Math.hypot(x - b.x, y - b.y) < minDist) return false;
  }
  return true;
}

function respotCueBall(balls: PoolBall[]): void {
  const candidates = [
    { x: 0.42, y: 0.50 },
    { x: 0.35, y: 0.35 },
    { x: 0.35, y: 0.65 },
    { x: 0.28, y: 0.50 },
    { x: 0.20, y: 0.50 },
  ];
  const spot =
    candidates.find((c) => isBallPlacementClear(balls, c.x, c.y, true)) ??
    candidates.find((c) => isBallPlacementClear(balls, c.x, c.y, false)) ??
    { x: 0.25, y: 0.50 };

  const cue = balls.find((b) => b.number === 0);
  if (cue) {
    cue.x = spot.x;
    cue.y = spot.y;
    cue.vx = 0;
    cue.vy = 0;
    cue.spinX = 0;
    cue.spinY = 0;
    cue.pocketed = false;
  }
}

function applyCueShot(
  balls: PoolBall[],
  angleRad: number,
  power: number,
  spinX: number,
  spinY: number
): void {
  const p = clamp(power, 0.05, 1.0);
  const speed = MIN_SHOT_SPEED + (MAX_SHOT_SPEED - MIN_SHOT_SPEED) * (p * p * 0.65 + p * 0.35);
  const dirX = Math.cos(angleRad);
  const dirY = Math.sin(angleRad);
  const cue = balls.find((b) => b.number === 0 && !b.pocketed);
  if (!cue) return;
  cue.vx = dirX * speed;
  cue.vy = dirY * speed;
  cue.spinX = clamp(spinX, -1, 1);
  cue.spinY = clamp(spinY, -1, 1);
}

function stepPhysics(
  balls: PoolBall[],
  dtSeconds: number,
  currentFirstHit: number | null,
  currentCushionAfterContact: boolean
): PhysicsEvents {
  const clampedDt = clamp(dtSeconds, 0.001, 0.04);
  const subDt = clampedDt / SUB_STEPS;
  const r = BALL_RADIUS;
  const minDist = r * 2;

  const ballHits: Array<{ x: number; y: number; speed: number }> = [];
  const cushionHits: Array<{ x: number; y: number; speed: number }> = [];
  const pocketed: Array<{ number: number; px: number; py: number }> = [];
  let firstHit = currentFirstHit;
  let cushionAfterContact = currentCushionAfterContact;

  for (let s = 0; s < SUB_STEPS; s++) {
    // 1. Move balls & apply felt friction
    for (const b of balls) {
      if (b.pocketed) continue;
      const spd = ballSpeed(b);
      if (spd > 0) {
        b.x += b.vx * subDt;
        b.y += b.vy * subDt;
        const decel = (LINEAR_FRICTION + spd * VELOCITY_DRAG) * subDt;
        const newSpd = Math.max(0, spd - decel);
        const ratio = spd > 1e-5 ? newSpd / spd : 0;
        b.vx *= ratio;
        b.vy *= ratio;
        if (newSpd < STOP_THRESHOLD) {
          b.vx = 0;
          b.vy = 0;
        }
        const decay = Math.max(0, 1 - SPIN_DECAY * subDt);
        b.spinX *= decay;
        b.spinY *= decay;
        b.rollAngle += (spd * subDt) / r;
      }
    }

    // 2. Pocket capture
    for (const b of balls) {
      if (b.pocketed) continue;
      for (let pIdx = 0; pIdx < POCKETS.length; pIdx++) {
        const pocket = POCKETS[pIdx];
        if (Math.hypot(b.x - pocket.x, b.y - pocket.y) < pocketRadius(pIdx)) {
          b.vx = 0;
          b.vy = 0;
          b.spinX = 0;
          b.spinY = 0;
          b.pocketed = true;
          pocketed.push({ number: b.number, px: pocket.x, py: pocket.y });
          break;
        }
      }
    }

    // 3. Cushion collisions with pocket cutouts & English spin throw
    for (const b of balls) {
      if (b.pocketed) continue;
      let hitRail = false;
      const nearSidePocketX = Math.abs(b.x - 1.0) < SIDE_POCKET_RADIUS * 0.85;
      const nearCornerPocketX = b.x < 0.08 || b.x > TABLE_W - 0.08;
      const nearCornerPocketY = b.y < 0.08 || b.y > TABLE_H - 0.08;

      if (b.x - r < 0 && !nearCornerPocketY) {
        b.x = r;
        const impact = Math.abs(b.vx);
        b.vx = impact * CUSHION_RESTITUTION;
        b.vy += b.spinX * impact * 0.24;
        b.spinX *= 0.65;
        if (impact > 0.04) {
          cushionHits.push({ x: 0, y: b.y, speed: impact });
          hitRail = true;
        }
      } else if (b.x + r > TABLE_W && !nearCornerPocketY) {
        b.x = TABLE_W - r;
        const impact = Math.abs(b.vx);
        b.vx = -impact * CUSHION_RESTITUTION;
        b.vy -= b.spinX * impact * 0.24;
        b.spinX *= 0.65;
        if (impact > 0.04) {
          cushionHits.push({ x: TABLE_W, y: b.y, speed: impact });
          hitRail = true;
        }
      }

      if (b.y - r < 0 && !nearSidePocketX && !nearCornerPocketX) {
        b.y = r;
        const impact = Math.abs(b.vy);
        b.vy = impact * CUSHION_RESTITUTION;
        b.vx -= b.spinX * impact * 0.24;
        b.spinX *= 0.65;
        if (impact > 0.04) {
          cushionHits.push({ x: b.x, y: 0, speed: impact });
          hitRail = true;
        }
      } else if (b.y + r > TABLE_H && !nearSidePocketX && !nearCornerPocketX) {
        b.y = TABLE_H - r;
        const impact = Math.abs(b.vy);
        b.vy = -impact * CUSHION_RESTITUTION;
        b.vx += b.spinX * impact * 0.24;
        b.spinX *= 0.65;
        if (impact > 0.04) {
          cushionHits.push({ x: b.x, y: TABLE_H, speed: impact });
          hitRail = true;
        }
      }

      b.x = clamp(b.x, r * 0.45, TABLE_W - r * 0.45);
      b.y = clamp(b.y, r * 0.45, TABLE_H - r * 0.45);
      if (hitRail && firstHit !== null) cushionAfterContact = true;
    }

    // 4. Elastic 2D ball-ball collisions with follow/draw/English transfer
    for (let i = 0; i < balls.length; i++) {
      const a = balls[i];
      if (a.pocketed) continue;
      for (let j = i + 1; j < balls.length; j++) {
        const b = balls[j];
        if (b.pocketed) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const distSq = dx * dx + dy * dy;
        if (distSq < minDist * minDist && distSq > 1e-8) {
          const dist = Math.sqrt(distSq);
          const nx = dx / dist;
          const ny = dy / dist;
          const overlap = (minDist - dist) * 0.5;
          a.x -= nx * overlap;
          a.y -= ny * overlap;
          b.x += nx * overlap;
          b.y += ny * overlap;

          const velAlongNormal = (b.vx - a.vx) * nx + (b.vy - a.vy) * ny;
          if (velAlongNormal < 0) {
            const impulse = -(1 + BALL_RESTITUTION) * velAlongNormal * 0.5;
            a.vx -= impulse * nx;
            a.vy -= impulse * ny;
            b.vx += impulse * nx;
            b.vy += impulse * ny;

            if (a.number === 0 && Math.abs(a.spinY) > 0.05) {
              const boost = a.spinY * Math.abs(velAlongNormal) * 0.42;
              a.vx += nx * boost;
              a.vy += ny * boost;
              a.spinY *= 0.25;
            } else if (b.number === 0 && Math.abs(b.spinY) > 0.05) {
              const boost = b.spinY * Math.abs(velAlongNormal) * 0.42;
              b.vx -= nx * boost;
              b.vy -= ny * boost;
              b.spinY *= 0.25;
            }

            const tx = -ny;
            const ty = nx;
            if (a.number === 0 && Math.abs(a.spinX) > 0.05) {
              const throwV = a.spinX * Math.abs(velAlongNormal) * 0.08;
              b.vx += tx * throwV;
              b.vy += ty * throwV;
              a.spinX *= 0.4;
            }

            const impactSpeed = Math.abs(velAlongNormal);
            if (impactSpeed > 0.05) {
              ballHits.push({ x: (a.x + b.x) * 0.5, y: (a.y + b.y) * 0.5, speed: impactSpeed });
            }
            if (firstHit === null) {
              if (a.number === 0) firstHit = b.number;
              else if (b.number === 0) firstHit = a.number;
            }
          }
        }
      }
    }
  }

  const anyMoving = balls.some((b) => !b.pocketed && ballSpeed(b) > STOP_THRESHOLD);
  return {
    ballHits,
    cushionHits,
    pocketed,
    firstHitBallNumber: firstHit,
    hitCushionAfterContact: cushionAfterContact,
    anyMoving,
  };
}

// ============================================================================
// 5. AUTHORITATIVE 8-BALL RULES ENGINE (Exact port of PoolRulesEngine.kt)
// ============================================================================

function hasRemainingGroupBalls(group: BallGroup, balls: PoolBall[]): boolean {
  if (group === "SOLIDS") return balls.some((b) => b.number >= 1 && b.number <= 7 && !b.pocketed);
  if (group === "STRIPES") return balls.some((b) => b.number >= 9 && b.number <= 15 && !b.pocketed);
  return balls.some((b) => b.number >= 1 && b.number <= 15 && b.number !== 8 && !b.pocketed);
}

function isLegalFirstHit(ballNumber: number, group: BallGroup, balls: PoolBall[]): boolean {
  if (ballNumber === 0) return false;
  if (group === "NONE") return ballNumber !== 8;
  if (group === "SOLIDS") {
    return hasRemainingGroupBalls("SOLIDS", balls)
      ? ballNumber >= 1 && ballNumber <= 7
      : ballNumber === 8;
  }
  return hasRemainingGroupBalls("STRIPES", balls)
    ? ballNumber >= 9 && ballNumber <= 15
    : ballNumber === 8;
}

function evaluateTurnOnServer(room: RoomState, event: TurnEventResult): void {
  const shooter = room.turnUid === room.host?.uid ? room.host : room.guest;
  const opponent = room.turnUid === room.host?.uid ? room.guest : room.host;
  if (!shooter || !opponent) return;

  const pocketedEight = event.pocketedNumbers.includes(8);
  const pocketedSolids = event.pocketedNumbers.filter((n) => n >= 1 && n <= 7);
  const pocketedStripes = event.pocketedNumbers.filter((n) => n >= 9 && n <= 15);

  let foulReason: string | null = null;
  if (event.scratched) {
    foulReason = "SCRATCH! Ball in hand";
  } else if (event.firstHitBallNumber === null) {
    foulReason = "FOUL: Missed all balls";
  } else if (!isLegalFirstHit(event.firstHitBallNumber, shooter.group, room.balls)) {
    foulReason = "FOUL: Hit wrong ball first";
  } else if (event.pocketedNumbers.length === 0 && !event.hitCushionAfterContact) {
    foulReason = "FOUL: No cushion after contact";
  }

  shooter.ballsPocketed += event.pocketedNumbers.length;

  // End-game check: 8-ball pocketed
  if (pocketedEight) {
    const clearedOwn =
      shooter.group !== "NONE" && !hasRemainingGroupBalls(shooter.group, room.balls);
    const shooterWins = clearedOwn && !event.scratched && foulReason === null;
    if (event.scratched) respotCueBall(room.balls);

    room.phase = "GAME_OVER";
    room.winnerUid = shooterWins ? shooter.uid : opponent.uid;
    room.turnUid = room.winnerUid;
    room.finishedAtMs = Date.now();
    room.statusBanner = shooterWins
      ? `${shooter.name} sank the 8-ball and won!`
      : `${shooter.name} committed an early/foul 8-ball!`;
    room.foulBanner = shooterWins ? null : room.statusBanner;
    return;
  }

  // Assign groups on open table after break
  let groupJustAssigned = false;
  if (foulReason === null && !room.isBreakShot && shooter.group === "NONE") {
    if (pocketedSolids.length > 0 && pocketedStripes.length === 0) {
      shooter.group = "SOLIDS";
      opponent.group = "STRIPES";
      groupJustAssigned = true;
    } else if (pocketedStripes.length > 0 && pocketedSolids.length === 0) {
      shooter.group = "STRIPES";
      opponent.group = "SOLIDS";
      groupJustAssigned = true;
    }
  }

  if (event.scratched) {
    respotCueBall(room.balls);
  }

  const pocketedOwn =
    shooter.group === "SOLIDS"
      ? pocketedSolids.length > 0
      : shooter.group === "STRIPES"
      ? pocketedStripes.length > 0
      : pocketedSolids.length > 0 || pocketedStripes.length > 0;

  const keepsTurn =
    foulReason === null &&
    (pocketedOwn || (room.isBreakShot && event.pocketedNumbers.length > 0));

  room.turnUid = keepsTurn ? shooter.uid : opponent.uid;
  room.phase = foulReason !== null ? "BALL_IN_HAND" : "AIMING";
  room.isBreakShot = false;
  room.spinX = 0;
  room.spinY = 0;
  room.aimPower = 0;
  room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
  room.foulBanner = foulReason;
  room.statusBanner = groupJustAssigned
    ? `${shooter.name} is ${shooter.group}!`
    : keepsTurn && event.pocketedNumbers.length > 0
    ? `${shooter.name} shoots again!`
    : foulReason === null
    ? `${(keepsTurn ? shooter : opponent).name}'s turn`
    : null;
}

function serializeBalls(balls: PoolBall[]) {
  // Compact rounding keeps WebSocket payloads ultra small & fast
  return balls.map((b) => ({
    n: b.number,
    x: Math.round(b.x * 10000) / 10000,
    y: Math.round(b.y * 10000) / 10000,
    r: Math.round(b.rollAngle * 100) / 100,
    p: b.pocketed ? 1 : 0,
  }));
}

// ============================================================================
// 6. DURABLE OBJECT — LIVE AUTHORITATIVE MATCH ROOM
// ============================================================================

export class PoolMatchRoom {
  private state: DurableObjectState;
  private env: Env;
  private room: RoomState | null = null;
  private sockets = new Map<WebSocket, { uid: string; name: string }>();
  private simTimer: ReturnType<typeof setInterval> | null = null;
  private lastAimBroadcastMs = 0;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
  }

  private async ensureLoaded(roomId: string): Promise<RoomState> {
    if (this.room) return this.room;
    const saved = await this.state.storage.get<RoomState>("room");
    if (saved) {
      this.room = saved;
      // If worker restarted mid-shot, settle gracefully to aiming
      if (this.room.phase === "BALLS_MOVING") {
        this.room.phase = "AIMING";
        this.room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
        await this.persist();
      }
      return this.room;
    }
    const created: RoomState = {
      roomId,
      stakeCoins: 500,
      phase: "WAITING",
      host: null,
      guest: null,
      turnUid: null,
      isBreakShot: true,
      turnDeadlineMs: 0,
      shotSeq: 0,
      balls: createStandardRack(),
      pocketedOrder: [],
      aimAngleRad: 0,
      aimPower: 0,
      spinX: 0,
      spinY: 0,
      winnerUid: null,
      statusBanner: "Waiting for opponent to join...",
      foulBanner: null,
      createdAtMs: Date.now(),
      finishedAtMs: null,
      resultReported: false,
    };
    this.room = created;
    await this.persist();
    return created;
  }

  private async persist(): Promise<void> {
    if (this.room) {
      await this.state.storage.put("room", this.room);
    }
  }

  private broadcast(payload: unknown, exclude?: WebSocket): void {
    const json = JSON.stringify(payload);
    for (const ws of this.sockets.keys()) {
      if (ws === exclude) continue;
      try {
        ws.send(json);
      } catch {
        // Closed socket handled on close listener
      }
    }
  }

  private send(ws: WebSocket, payload: unknown): void {
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // Ignore dead socket
    }
  }

  private roomSnapshot(room: RoomState) {
    return {
      type: "ROOM_STATE",
      roomId: room.roomId,
      stakeCoins: room.stakeCoins,
      phase: room.phase,
      host: room.host,
      guest: room.guest,
      turnUid: room.turnUid,
      isBreakShot: room.isBreakShot,
      turnRemainingSec:
        room.phase === "AIMING" || room.phase === "BALL_IN_HAND"
          ? Math.max(0, Math.ceil((room.turnDeadlineMs - Date.now()) / 1000))
          : Math.round(TURN_DURATION_MS / 1000),
      shotSeq: room.shotSeq,
      balls: serializeBalls(room.balls),
      pocketedOrder: room.pocketedOrder,
      aimAngleRad: room.aimAngleRad,
      aimPower: room.aimPower,
      spinX: room.spinX,
      spinY: room.spinY,
      winnerUid: room.winnerUid,
      statusBanner: room.statusBanner,
      foulBanner: room.foulBanner,
    };
  }

  private async scheduleTurnAlarm(): Promise<void> {
    if (!this.room) return;
    if (this.room.phase === "AIMING" || this.room.phase === "BALL_IN_HAND") {
      await this.state.storage.setAlarm(this.room.turnDeadlineMs);
    } else {
      await this.state.storage.deleteAlarm();
    }
  }

  async alarm(): Promise<void> {
    const room = await this.ensureLoaded(this.room?.roomId ?? "unknown");
    if (room.phase !== "AIMING" && room.phase !== "BALL_IN_HAND") return;
    if (Date.now() < room.turnDeadlineMs - 200) {
      await this.scheduleTurnAlarm();
      return;
    }

    // Turn expired -> switch turn & award Ball-In-Hand to opponent
    const opponent = room.turnUid === room.host?.uid ? room.guest : room.host;
    if (opponent) {
      room.turnUid = opponent.uid;
      room.phase = "BALL_IN_HAND";
      room.isBreakShot = false;
      room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
      room.foulBanner = "Time's up! Turn skipped — Ball in hand";
      room.statusBanner = `${opponent.name}'s turn`;
      await this.persist();
      await this.scheduleTurnAlarm();
      this.broadcast(this.roomSnapshot(room));
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const roomId = url.pathname.split("/").filter(Boolean)[1] || "default";
    const room = await this.ensureLoaded(roomId);

    // Health/state inspection endpoint
    if (request.headers.get("Upgrade") !== "websocket") {
      return Response.json({
        roomId: room.roomId,
        phase: room.phase,
        players: [room.host?.name, room.guest?.name].filter(Boolean),
        shotSeq: room.shotSeq,
      });
    }

    const uid = request.headers.get("X-Player-Uid") || "";
    const verifiedName = request.headers.get("X-Player-Name") || "Player";
    if (!uid) return new Response("Missing verified user", { status: 401 });

    // Only allow host, guest, or a new player if a slot is open (reconnection supported!)
    const isExisting = room.host?.uid === uid || room.guest?.uid === uid;
    if (!isExisting && room.host && room.guest) {
      return new Response("Room is full", { status: 403 });
    }

    const pair = new WebSocketPair();
    const [clientSocket, serverSocket] = Object.values(pair);
    serverSocket.accept();

    if (!room.host) {
      room.host = {
        uid,
        name: verifiedName,
        avatarId: "av_crown",
        cueId: "classic_wood",
        level: 1,
        connected: true,
        lastSeenMs: Date.now(),
        group: "NONE",
        ballsPocketed: 0,
        shotsTaken: 0,
      };
      room.statusBanner = "Waiting for opponent to join...";
    } else if (room.host.uid === uid) {
      room.host.connected = true;
      room.host.lastSeenMs = Date.now();
    } else if (!room.guest) {
      room.guest = {
        uid,
        name: verifiedName,
        avatarId: "av_eight",
        cueId: "classic_wood",
        level: 1,
        connected: true,
        lastSeenMs: Date.now(),
        group: "NONE",
        ballsPocketed: 0,
        shotsTaken: 0,
      };
      // Both players present -> start match immediately!
      room.phase = "AIMING";
      room.turnUid = room.host.uid;
      room.isBreakShot = true;
      room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
      room.statusBanner = `${room.host.name} breaks first!`;
      room.foulBanner = null;
      await this.scheduleTurnAlarm();
    } else if (room.guest.uid === uid) {
      room.guest.connected = true;
      room.guest.lastSeenMs = Date.now();
    }

    this.sockets.set(serverSocket, { uid, name: verifiedName });
    await this.persist();

    // Send full state to connecting client & notify opponent
    this.send(serverSocket, this.roomSnapshot(room));
    this.broadcast(
      { type: "PLAYER_STATUS", uid, name: verifiedName, connected: true, room: this.roomSnapshot(room) },
      serverSocket
    );

    serverSocket.addEventListener("message", (evt) => {
      if (typeof evt.data === "string") {
        this.handleMessage(serverSocket, uid, evt.data).catch((err) => {
          this.send(serverSocket, { type: "ERROR", message: String(err?.message ?? err) });
        });
      }
    });

    const onDisconnect = async () => {
      this.sockets.delete(serverSocket);
      if (room.host?.uid === uid) room.host.connected = false;
      if (room.guest?.uid === uid) room.guest.connected = false;
      await this.persist();
      this.broadcast({ type: "PLAYER_STATUS", uid, connected: false });
    };

    serverSocket.addEventListener("close", onDisconnect);
    serverSocket.addEventListener("error", onDisconnect);

    return new Response(null, { status: 101, webSocket: clientSocket });
  }

  private async handleMessage(ws: WebSocket, uid: string, raw: string): Promise<void> {
    if (raw.length > 4096) return; // Basic payload guard
    const room = await this.ensureLoaded(this.room?.roomId ?? "default");
    let msg: ClientMessage;
    try {
      msg = JSON.parse(raw) as ClientMessage;
    } catch {
      this.send(ws, { type: "ERROR", message: "Invalid JSON" });
      return;
    }

    const slot = room.host?.uid === uid ? room.host : room.guest?.uid === uid ? room.guest : null;
    if (!slot) return;
    slot.lastSeenMs = Date.now();

    switch (msg.type) {
      case "PING":
        this.send(ws, { type: "PONG", serverTimeMs: Date.now() });
        return;

      case "JOIN_INFO":
        if (typeof msg.name === "string" && msg.name.trim().length >= 2) {
          slot.name = msg.name.trim().slice(0, 24);
        }
        if (typeof msg.avatarId === "string") slot.avatarId = msg.avatarId.slice(0, 32);
        if (typeof msg.cueId === "string") slot.cueId = msg.cueId.slice(0, 40);
        if (isFiniteNum(msg.level)) slot.level = clamp(Math.floor(msg.level), 1, 500);
        if (room.phase === "WAITING" && room.host?.uid === uid && isFiniteNum(msg.stakeCoins)) {
          room.stakeCoins = clamp(Math.floor(msg.stakeCoins), 0, 1_000_000);
        }
        await this.persist();
        this.broadcast(this.roomSnapshot(room));
        return;

      case "REACTION": {
        const emoji = typeof msg.emoji === "string" ? msg.emoji.slice(0, 8) : undefined;
        const preset = typeof msg.preset === "string" ? msg.preset.slice(0, 40) : undefined;
        if (emoji || preset) {
          this.broadcast({ type: "REACTION", uid, name: slot.name, emoji, preset });
        }
        return;
      }

      case "AIM_UPDATE":
        if (room.turnUid !== uid || room.phase !== "AIMING") return;
        if (!isFiniteNum(msg.angleRad)) return;
        room.aimAngleRad = msg.angleRad;
        if (isFiniteNum(msg.power)) room.aimPower = clamp(msg.power, 0, 1);
        const now = Date.now();
        if (now - this.lastAimBroadcastMs >= 33) {
          this.lastAimBroadcastMs = now;
          this.broadcast(
            { type: "AIM_UPDATE", uid, angleRad: room.aimAngleRad, power: room.aimPower },
            ws
          );
        }
        return;

      case "SPIN_UPDATE":
        if (room.turnUid !== uid || (room.phase !== "AIMING" && room.phase !== "BALL_IN_HAND")) return;
        if (isFiniteNum(msg.spinX)) room.spinX = clamp(msg.spinX, -1, 1);
        if (isFiniteNum(msg.spinY)) room.spinY = clamp(msg.spinY, -1, 1);
        this.broadcast({ type: "SPIN_UPDATE", uid, spinX: room.spinX, spinY: room.spinY }, ws);
        return;

      case "PLACE_CUE_BALL":
        if (room.turnUid !== uid || room.phase !== "BALL_IN_HAND") return;
        if (!isFiniteNum(msg.x) || !isFiniteNum(msg.y)) return;
        if (!isBallPlacementClear(room.balls, msg.x, msg.y, room.isBreakShot)) return;
        {
          const cue = room.balls.find((b) => b.number === 0);
          if (cue) {
            cue.x = msg.x;
            cue.y = msg.y;
            cue.pocketed = false;
          }
        }
        this.broadcast({ type: "CUE_BALL_MOVED", uid, x: msg.x, y: msg.y });
        return;

      case "CONFIRM_BALL_PLACEMENT":
        if (room.turnUid !== uid || room.phase !== "BALL_IN_HAND") return;
        room.phase = "AIMING";
        room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
        await this.persist();
        await this.scheduleTurnAlarm();
        this.broadcast(this.roomSnapshot(room));
        return;

      case "SHOOT":
        if (room.turnUid !== uid || room.phase !== "AIMING") {
          this.send(ws, { type: "ERROR", message: "Not your turn or shot already in progress" });
          return;
        }
        if (!isFiniteNum(msg.angleRad) || !isFiniteNum(msg.power)) {
          this.send(ws, { type: "ERROR", message: "Invalid shot parameters" });
          return;
        }
        const power = clamp(msg.power, 0.05, 1.0);
        const spinX = isFiniteNum(msg.spinX) ? clamp(msg.spinX, -1, 1) : 0;
        const spinY = isFiniteNum(msg.spinY) ? clamp(msg.spinY, -1, 1) : 0;
        await this.startAuthoritativeShot(room, slot, msg.angleRad, power, spinX, spinY);
        return;

      case "FORFEIT": {
        if (room.phase === "GAME_OVER" || !room.host || !room.guest) return;
        const opp = room.host.uid === uid ? room.guest : room.host;
        room.phase = "GAME_OVER";
        room.winnerUid = opp.uid;
        room.finishedAtMs = Date.now();
        room.statusBanner = `${slot.name} forfeited — ${opp.name} wins!`;
        await this.persist();
        await this.state.storage.deleteAlarm();
        this.broadcast(this.roomSnapshot(room));
        await this.reportResultIfConfigured(room);
        return;
      }

      case "REQUEST_REMATCH":
        if (room.phase !== "GAME_OVER" || !room.host || !room.guest) return;
        room.balls = createStandardRack();
        room.pocketedOrder = [];
        room.host.group = "NONE";
        room.guest.group = "NONE";
        room.host.ballsPocketed = 0;
        room.guest.ballsPocketed = 0;
        room.host.shotsTaken = 0;
        room.guest.shotsTaken = 0;
        room.winnerUid = null;
        room.finishedAtMs = null;
        room.resultReported = false;
        room.isBreakShot = true;
        room.phase = "AIMING";
        room.turnUid = room.host.uid;
        room.spinX = 0;
        room.spinY = 0;
        room.aimPower = 0;
        room.foulBanner = null;
        room.statusBanner = `Rematch! ${room.host.name} breaks first!`;
        room.turnDeadlineMs = Date.now() + TURN_DURATION_MS;
        await this.persist();
        await this.scheduleTurnAlarm();
        this.broadcast(this.roomSnapshot(room));
        return;
    }
  }

  private async startAuthoritativeShot(
    room: RoomState,
    shooter: PlayerSlot,
    angleRad: number,
    power: number,
    spinX: number,
    spinY: number
  ): Promise<void> {
    if (this.simTimer) clearInterval(this.simTimer);

    room.phase = "BALLS_MOVING";
    room.shotSeq += 1;
    room.aimAngleRad = angleRad;
    room.aimPower = power;
    room.spinX = spinX;
    room.spinY = spinY;
    room.foulBanner = null;
    room.statusBanner = null;
    shooter.shotsTaken += 1;

    await this.state.storage.deleteAlarm();
    applyCueShot(room.balls, angleRad, power, spinX, spinY);

    this.broadcast({
      type: "SHOT_START",
      shotSeq: room.shotSeq,
      shooterUid: shooter.uid,
      angleRad,
      power,
      spinX,
      spinY,
      balls: serializeBalls(room.balls),
    });

    const startMs = Date.now();
    let lastTickMs = startMs;
    let firstHitBallNumber: number | null = null;
    let hitCushionAfterContact = false;
    const pocketedThisShot: number[] = [];

    this.simTimer = setInterval(async () => {
      const now = Date.now();
      const dt = (now - lastTickMs) / 1000;
      lastTickMs = now;

      const ev = stepPhysics(room.balls, dt, firstHitBallNumber, hitCushionAfterContact);
      firstHitBallNumber = ev.firstHitBallNumber;
      hitCushionAfterContact = ev.hitCushionAfterContact;

      for (const pk of ev.pocketed) {
        pocketedThisShot.push(pk.number);
        if (pk.number !== 0 && !room.pocketedOrder.includes(pk.number)) {
          room.pocketedOrder.push(pk.number);
        }
      }

      // Broadcast authoritative ball positions & sound triggers (~30 Hz)
      this.broadcast({
        type: "PHYSICS_FRAME",
        shotSeq: room.shotSeq,
        balls: serializeBalls(room.balls),
        ballHitSpeed: ev.ballHits.length > 0 ? Math.max(...ev.ballHits.map((h) => h.speed)) : 0,
        cushionHitSpeed:
          ev.cushionHits.length > 0 ? Math.max(...ev.cushionHits.map((h) => h.speed)) : 0,
        pocketed: ev.pocketed,
      });

      const timedOut = (now - startMs) / 1000 >= MAX_SHOT_SIM_SECONDS;
      if (!ev.anyMoving || timedOut) {
        if (this.simTimer) {
          clearInterval(this.simTimer);
          this.simTimer = null;
        }
        // Snap remaining velocities to clean zero
        for (const b of room.balls) {
          b.vx = 0;
          b.vy = 0;
        }

        evaluateTurnOnServer(room, {
          pocketedNumbers: pocketedThisShot.filter((n) => n !== 0),
          scratched: pocketedThisShot.includes(0),
          firstHitBallNumber,
          hitCushionAfterContact,
        });

        await this.persist();
        await this.scheduleTurnAlarm();

        this.broadcast({
          type: "TURN_RESOLVED",
          shotSeq: room.shotSeq,
          ...this.roomSnapshot(room),
        });

        if (room.phase === "GAME_OVER") {
          await this.reportResultIfConfigured(room);
        }
      }
    }, SIMULATION_TICK_MS);
  }

  /**
   * Optional verified match-end webhook to update Firestore coins/XP/match history safely.
   * Never trusts client claims — only sends server-computed winner & stats.
   */
  private async reportResultIfConfigured(room: RoomState): Promise<void> {
    if (room.resultReported || !this.env.MATCH_CALLBACK_URL || !this.env.MATCH_CALLBACK_SECRET) {
      return;
    }
    try {
      const resp = await fetch(this.env.MATCH_CALLBACK_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.env.MATCH_CALLBACK_SECRET}`,
        },
        body: JSON.stringify({
          roomId: room.roomId,
          winnerUid: room.winnerUid,
          stakeCoins: room.stakeCoins,
          host: room.host,
          guest: room.guest,
          finishedAtMs: room.finishedAtMs,
          projectId: this.env.FIREBASE_PROJECT_ID,
          databaseId: this.env.FIRESTORE_DATABASE_ID,
        }),
      });
      if (resp.ok) {
        room.resultReported = true;
        await this.persist();
      }
    } catch {
      // Non-fatal; retry hook can be added if needed
    }
  }
}

// ============================================================================
// 7. WORKER HTTP ENTRYPOINT — Auth check + Route to Durable Object
// ============================================================================

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Health check route
    if (url.pathname === "/" || url.pathname === "/health") {
      return Response.json({
        service: "gm-8ball-pool-live-server",
        status: "ok",
        physicsSubSteps: SUB_STEPS,
        tickHz: Math.round(1000 / SIMULATION_TICK_MS),
      });
    }

    // Route: wss://<worker>/room/<ROOM_CODE>?token=<FIREBASE_ID_TOKEN>
    const match = /^\/room\/([A-Za-z0-9_-]{3,48})$/.exec(url.pathname);
    if (!match) {
      return new Response("Not Found. Use /room/{roomId}", { status: 404 });
    }
    const roomId = match[1].toUpperCase();

    if (request.headers.get("Upgrade") !== "websocket") {
      // Non-WebSocket GET returns safe room status summary
      const stub = env.POOL_ROOMS.get(env.POOL_ROOMS.idFromName(roomId));
      return stub.fetch(request);
    }

    // Extract Firebase ID token from query string or Authorization header
    const authHeader = request.headers.get("Authorization");
    const bearer = authHeader?.startsWith("Bearer ") ? authHeader.slice(7) : null;
    const token = url.searchParams.get("token") || bearer || "";

    let user: VerifiedUser | null = null;
    if (token) {
      user = await verifyFirebaseIdToken(token, env.FIREBASE_PROJECT_ID);
    } else if (env.ALLOW_DEV_AUTH === "true") {
      const devUid = url.searchParams.get("devUid");
      const devName = url.searchParams.get("devName") || "DevPlayer";
      if (devUid) user = { uid: devUid.slice(0, 48), name: devName.slice(0, 24) };
    }

    if (!user) {
      return new Response("Unauthorized: Valid Firebase ID token required", { status: 401 });
    }

    // Route both players into the SAME single Durable Object for this roomId
    const id = env.POOL_ROOMS.idFromName(roomId);
    const stub = env.POOL_ROOMS.get(id);

    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set("X-Player-Uid", user.uid);
    forwardedHeaders.set("X-Player-Name", user.name);

    return stub.fetch(new Request(request.url, { headers: forwardedHeaders }));
  },
};
