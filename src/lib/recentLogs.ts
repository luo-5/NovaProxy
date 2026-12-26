/** A fixed-size queue for the live feed. The cursor also deduplicates delayed IPC snapshots. */
export class RecentLogs<T extends { seq: number }> {
  private entries: T[] = [];
  private ids = new Set<number>();
  private head = 0;
  private changed = false;
  private newest = 0;

  constructor(private readonly capacity: number) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw new RangeError("Invalid log capacity");
  }

  get cursor(): number | undefined {
    return this.newest || undefined;
  }

  push(entry: T): boolean {
    if (this.ids.has(entry.seq)) return false;
    // Concurrent producers can deliver an event after its successor. Avoid evicting
    // a newer line for an old event that has already fallen outside the window.
    if (entry.seq < this.newest) {
      if (this.entries.length === this.capacity && entry.seq < this.entries[this.head].seq) {
        return false;
      }
      this.merge([entry]);
      return true;
    }
    if (this.entries.length === this.capacity) {
      this.ids.delete(this.entries[this.head].seq);
      this.entries[this.head] = entry;
      this.head = (this.head + 1) % this.capacity;
    } else {
      this.entries.push(entry);
    }
    this.ids.add(entry.seq);
    this.newest = Math.max(this.newest, entry.seq);
    this.changed = true;
    return true;
  }

  // Snapshots can overlap or arrive after live events. Keep the newer live values.
  merge(entries: T[]) {
    if (entries.length === 0) return;
    const all = new Map(entries.map((item) => [item.seq, item]));
    for (const item of this.entries) all.set(item.seq, item);
    this.entries = [...all.values()].sort((a, b) => a.seq - b.seq).slice(-this.capacity);
    this.ids = new Set(this.entries.map((item) => item.seq));
    this.head = 0;
    this.newest = this.entries[this.entries.length - 1].seq;
    this.changed = true;
  }

  snapshot(): T[] | undefined {
    if (!this.changed) return;
    this.changed = false;
    if (!this.head) return this.entries.slice();
    const result = this.entries.slice(this.head);
    for (let i = 0; i < this.head; i++) result.push(this.entries[i]);
    return result;
  }
}
