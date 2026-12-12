export type Theme = "light" | "dark";

/** Where the person's choice is kept in this browser. */
export const THEME_STORAGE_KEY = "blindpoc-theme";

/** The saved choice wins; anything else falls back to the system setting. */
export function resolveTheme(saved: string | null, systemPrefersDark: boolean): Theme {
  if (saved === "light" || saved === "dark") return saved;
  return systemPrefersDark ? "dark" : "light";
}

/**
 * Runs in <head> before the first paint so a saved choice shows without a flash. It only ever
 * writes "light" or "dark"; without a saved choice the CSS follows the system.
 */
export const THEME_BOOT_SCRIPT = `try{var t=localStorage.getItem(${JSON.stringify(THEME_STORAGE_KEY)});if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch(e){}`;
