export type Platform = "linux" | "windows";

const KEY = "ea-platform";
const LINEAGE_KEY = "ea-lineage-default";

/** WEBA upgrades default to Windows; fresh choice sticks in localStorage. */
export function getPlatform(): Platform {
  const raw = (localStorage.getItem(KEY) || "").toLowerCase();
  if (raw === "windows" || raw === "weba") return "windows";
  if (raw === "linux" || raw === "leba") return "linux";
  // First visit after WEBA→EA upgrade: prefer windows.
  const lineage = (localStorage.getItem(LINEAGE_KEY) || "windows").toLowerCase();
  return lineage === "linux" ? "linux" : "windows";
}

export function applyPlatformTheme(platform: Platform = getPlatform()) {
  document.documentElement.dataset.platform = platform;
}

export function setPlatform(platform: Platform) {
  localStorage.setItem(KEY, platform);
  applyPlatformTheme(platform);
}

export function accentColor(): string {
  return getComputedStyle(document.documentElement).getPropertyValue("--accent").trim() || "#0D9488";
}

export function platformLabel(platform: Platform = getPlatform()) {
  return platform === "windows" ? "WEBA" : "LEBA";
}

export function platformTitle(platform: Platform = getPlatform()) {
  return platform === "windows" ? "Windows" : "Linux";
}

export function otherPlatform(platform: Platform = getPlatform()): Platform {
  return platform === "windows" ? "linux" : "windows";
}
