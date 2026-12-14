// Client-side extension decision ring buffer and query-private trace exporter.

interface QfTrackedDecision {
  timestampUnix: number;
  host: string;
  resourceType: string;
  action: string;
  matchedListEntry: string;
  listId: string;
  expectedSideEffect: string;
  redactedUrl: string;
}

class QfDecisionRingStore {
  private readonly capacity: number;
  private entries: QfTrackedDecision[] = [];

  constructor(capacity = 128) {
    this.capacity = capacity;
  }

  public record(decision: QfTrackedDecision): void {
    this.entries.push({
      ...decision,
      redactedUrl: QfDecisionRingStore.stripQuery(decision.redactedUrl),
    });
    if (this.entries.length > this.capacity) {
      this.entries.shift();
    }
  }

  public filterByAction(action: string): QfTrackedDecision[] {
    return this.entries.filter((e) => e.action === action);
  }

  public filterByResourceType(resourceType: string): QfTrackedDecision[] {
    return this.entries.filter((e) => e.resourceType === resourceType);
  }

  public recent(limit = 16): QfTrackedDecision[] {
    return this.entries.slice(-limit).reverse();
  }

  public countsSeparated(): {
    networkBlocked: number;
    cosmeticHidden: number;
    popupsBlocked: number;
    protectiveWarnings: number;
  } {
    let networkBlocked = 0;
    let cosmeticHidden = 0;
    let popupsBlocked = 0;
    let protectiveWarnings = 0;
    for (const e of this.entries) {
      if (e.action === "block") networkBlocked += 1;
      else if (e.action === "hide_cosmetic") cosmeticHidden += 1;
      else if (e.action === "block_popup") popupsBlocked += 1;
      else if (e.action === "warn_protective") protectiveWarnings += 1;
    }
    return { networkBlocked, cosmeticHidden, popupsBlocked, protectiveWarnings };
  }

  public static stripQuery(rawUrl: string): string {
    try {
      const u = new URL(rawUrl);
      return `${u.protocol}//${u.host}${u.pathname}`;
    } catch {
      return "[redacted]";
    }
  }
}

(globalThis as unknown as { QfDecisionRingStore?: typeof QfDecisionRingStore }).QfDecisionRingStore =
  QfDecisionRingStore;
