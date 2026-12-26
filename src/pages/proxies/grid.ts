export const CARD_ROW_HEIGHT = 108; // h-[96px] card + 12px gap-3
export const MOBILE_CARD_ROW_HEIGHT = 72; // min-h-[64px] card + 8px gap

export type SortOrderMode = "order" | "latency" | "name";
export const SORT_CYCLE: SortOrderMode[] = ["order", "latency", "name"];
