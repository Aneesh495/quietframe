interface QfPolicyDeltaEnvelope {
  schemaVersion: 1;
  policySha256: string;
  updatedAtUnix: number;
  temporaryAllowHosts: Array<{
    host: string;
    expiresAtUnix: number;
    reason: string;
  }>;
  disabledCategories: string[];
  protectiveOptIn: boolean;
  telemetryOptOutLocked: true;
}

interface QfStorageLike {
  get: (key: string) => Promise<Record<string, unknown>>;
  set: (items: Record<string, unknown>) => Promise<void>;
}

const QF_SYNC_STORAGE_KEY = "quietframe_policy_delta_v1";

function qfCreateEmptyDelta(policySha256: string, nowUnix: number): QfPolicyDeltaEnvelope {
  return {
    schemaVersion: 1,
    policySha256,
    updatedAtUnix: nowUnix,
    temporaryAllowHosts: [],
    disabledCategories: [],
    protectiveOptIn: false,
    telemetryOptOutLocked: true,
  };
}

function qfPruneExpiredHostAllows(
  delta: QfPolicyDeltaEnvelope,
  nowUnix: number
): QfPolicyDeltaEnvelope {
  const active = delta.temporaryAllowHosts.filter((entry) => entry.expiresAtUnix > nowUnix);
  return {
    ...delta,
    updatedAtUnix: nowUnix,
    temporaryAllowHosts: active,
  };
}

function qfUpsertTemporaryHostAllow(
  delta: QfPolicyDeltaEnvelope,
  host: string,
  ttlSeconds: number,
  reason: string,
  nowUnix: number
): QfPolicyDeltaEnvelope {
  const cleanHost = host.trim().toLowerCase().replace(/\.$/, "");
  if (!cleanHost) {
    throw new Error("Host must not be empty when creating temporary site override.");
  }
  const cleanTtl = Math.max(30, Math.min(ttlSeconds, 86400));
  const filtered = delta.temporaryAllowHosts.filter(
    (entry) => entry.host !== cleanHost && entry.expiresAtUnix > nowUnix
  );
  filtered.push({
    host: cleanHost,
    expiresAtUnix: nowUnix + cleanTtl,
    reason: reason.trim() || "Site owner compatibility check",
  });
  filtered.sort((a, b) => a.host.localeCompare(b.host));

  return {
    ...delta,
    updatedAtUnix: nowUnix,
    temporaryAllowHosts: filtered,
  };
}

function qfToggleCategoryOverride(
  delta: QfPolicyDeltaEnvelope,
  category: string,
  enabled: boolean,
  nowUnix: number
): QfPolicyDeltaEnvelope {
  const nextSet = new Set(delta.disabledCategories);
  if (enabled) {
    nextSet.delete(category);
  } else {
    nextSet.add(category);
  }
  return {
    ...delta,
    updatedAtUnix: nowUnix,
    disabledCategories: Array.from(nextSet).sort(),
  };
}

async function qfLoadPolicyDelta(
  storage: QfStorageLike,
  fallbackSha: string,
  nowUnix: number
): Promise<QfPolicyDeltaEnvelope> {
  const raw = await storage.get(QF_SYNC_STORAGE_KEY);
  const candidate = raw[QF_SYNC_STORAGE_KEY] as Partial<QfPolicyDeltaEnvelope> | undefined;
  if (!candidate || candidate.schemaVersion !== 1 || !Array.isArray(candidate.temporaryAllowHosts)) {
    return qfCreateEmptyDelta(fallbackSha, nowUnix);
  }
  const normalized: QfPolicyDeltaEnvelope = {
    schemaVersion: 1,
    policySha256: typeof candidate.policySha256 === "string" ? candidate.policySha256 : fallbackSha,
    updatedAtUnix: typeof candidate.updatedAtUnix === "number" ? candidate.updatedAtUnix : nowUnix,
    temporaryAllowHosts: candidate.temporaryAllowHosts,
    disabledCategories: Array.isArray(candidate.disabledCategories) ? candidate.disabledCategories : [],
    protectiveOptIn: Boolean(candidate.protectiveOptIn),
    telemetryOptOutLocked: true,
  };
  return qfPruneExpiredHostAllows(normalized, nowUnix);
}

async function qfSavePolicyDelta(
  storage: QfStorageLike,
  delta: QfPolicyDeltaEnvelope,
  nowUnix: number
): Promise<QfPolicyDeltaEnvelope> {
  const sanitized = qfPruneExpiredHostAllows(delta, nowUnix);
  await storage.set({ [QF_SYNC_STORAGE_KEY]: sanitized });
  return sanitized;
}
