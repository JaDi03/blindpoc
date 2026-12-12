"use client";

import { useEffect, useState } from "react";
import { THEME_STORAGE_KEY, resolveTheme, type Theme } from "../lib/theme.ts";
import styles from "./ThemeToggle.module.css";

function currentTheme(): Theme {
  const set = document.documentElement.dataset.theme ?? null;
  return resolveTheme(set, window.matchMedia("(prefers-color-scheme: dark)").matches);
}

export function ThemeToggle() {
  // unknown until the browser runs: the server cannot see the saved choice or the system setting
  const [theme, setTheme] = useState<Theme | null>(null);

  useEffect(() => {
    setTheme(currentTheme());
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const follow = () => {
      setTheme(currentTheme());
    };
    media.addEventListener("change", follow);
    return () => {
      media.removeEventListener("change", follow);
    };
  }, []);

  const next: Theme = theme === "dark" ? "light" : "dark";

  return (
    <button
      type="button"
      className={styles.toggle}
      aria-label={theme === null ? "Switch theme" : `Switch to ${next} mode`}
      disabled={theme === null}
      onClick={() => {
        document.documentElement.dataset.theme = next;
        try {
          localStorage.setItem(THEME_STORAGE_KEY, next);
        } catch {
          // storage blocked: the choice lasts until the page is closed
        }
        setTheme(next);
      }}
    >
      <svg viewBox="0 0 24 24" aria-hidden="true" className={styles.icon}>
        {theme === "dark" ? (
          <>
            <circle cx="12" cy="12" r="4.5" />
            <path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8" />
          </>
        ) : (
          <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" />
        )}
      </svg>
    </button>
  );
}
