interface QfTelemetryConfig {
  telemetryEnabled: boolean;
  keepQueryDetailsPrivate: boolean;
  maxRingEntries: number;
}

interface QfSanitizedTelemetryRecord {
  seq: number;
  timestampUnix: number;
  subsystem: "dnr" | "webrequest" | "cosmetic" | "protective" | "override";
  action: string;
  redactedOrigin: string;
  ruleId: string | null;
  listId: string | null;
  networkBytesSaved: number;
  cosmeticHiddenCount: number;
}

class QfPrivacyTelemetryRing {
  private readonly cfg: QfTelemetryConfig;
  private nextSeq = 1;
  private readonly records: QfSanitizedTelemetryRecord[] = [];

  constructor(cfg?: Partial<QfTelemetryConfig>) {
    this.cfg = {
      telemetryEnabled: cfg?.telemetryEnabled ?? false,
      keepQueryDetailsPrivate: cfg?.keepQueryDetailsPrivate ?? true,
      maxRingEntries: Math.max(16, cfg?.maxRingEntries ?? 256),
    };
  }

  public scrubUrlForDisplay(rawUrl: string): string {
    try {
      const parsed = new URL(rawUrl);
      if (this.cfg.keepQueryDetailsPrivate) {
        return `${parsed.protocol}//${parsed.host}`;
      }
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    } catch {
      return "[invalid-url]";
    }
  }

  public recordEvent(input: {
    timestampUnix: number;
    subsystem: QfSanitizedTelemetryRecord["subsystem"];
    action: string;
    requestUrl: string;
    ruleId: string | null;
    listId: string | null;
    networkBytesSaved: number;
    cosmeticHiddenCount: number;
  }): QfSanitizedTelemetryRecord | null {
    // Telemetry defaults to strictly disabled; do not persist events when opted out.
    if (!this.cfg.telemetryEnabled) {
      return null;
    }

    const sanitizedBytes = input.cosmeticHiddenCount > 0 ? 0 : Math.max(0, input.networkBytesSaved);
    const rec: QfSanitizedTelemetryRecord = {
      seq: this.nextSeq++,
      timestampUnix: input.timestampUnix,
      subsystem: input.subsystem,
      action: input.action,
      redactedOrigin: this.scrubUrlForDisplay(input.requestUrl),
      ruleId: input.ruleId,
      listId: input.listId,
      networkBytesSaved: sanitizedBytes,
      cosmeticHiddenCount: Math.max(0, input.cosmeticHiddenCount),
    };

    if (this.records.length >= this.cfg.maxRingEntries) {
      this.records.shift();
    }
    this.records.push(rec);
    return rec;
  }

  public snapshot(): QfSanitizedTelemetryRecord[] {
    return [...this.records];
  }

  public exportRedactedJson(): string {
    return JSON.stringify(
      {
        telemetryEnabled: this.cfg.telemetryEnabled,
        keepQueryDetailsPrivate: this.cfg.keepQueryDetailsPrivate,
        entryCount: this.records.length,
        entries: this.records,
      },
      null,
      2
    );
  }

  public clear(): void {
    this.records.length = 0;
  }
}
