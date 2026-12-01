// Password strength via zxcvbn-ts. The estimator and its dictionaries (~1–2 MB)
// are loaded on first use as a separate chunk, so the app starts fast.
let loading = null;

function load() {
  loading ??= import('./zx.js');
  return loading;
}

/** Words that make a password obviously guessable for this app/its users. */
const APP_WORDS = ['vaultotp', 'vault', 'otp', 'bbutech', 'bbu', 'parola', 'parolă', 'password', 'master', 'seif', 'cont'];

/**
 * @returns {Promise<{ score: 0|1|2|3|4, guessesLog10: number }>}
 */
export async function estimate(password, userInputs = []) {
  const { check } = await load();
  const r = check(String(password || ''), [...APP_WORDS, ...userInputs.filter(Boolean).map(String)]);
  return { score: r.score, guessesLog10: r.guessesLog10 };
}

/** Starts the download early (e.g. when a password field is focused). */
export const preload = () => { load().catch(() => {}); };

/** Master password policy: ≥ 12 characters and zxcvbn score 4 (≥ 10^10 estimated guesses). */
export const MASTER_MIN_LENGTH = 12;
export const MASTER_MIN_SCORE = 4;
