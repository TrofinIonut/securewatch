'use strict';

const DEFAULT_TIMEOUT_MS = 5000;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 30000;
const DEFAULT_MAX_ITERATIONS = 50;
const MAX_ITERATIONS = 100;
const MAX_DELAY_MS = 1000;

function boundedInteger(value, fallback, min, max) {
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? Math.min(Math.max(parsed, min), max) : fallback;
}

function getSimulatorLimits(env = process.env) {
  return {
    timeoutMs: boundedInteger(env.SIMULATOR_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
    maxIterations: boundedInteger(env.SIMULATOR_MAX_ITERATIONS, DEFAULT_MAX_ITERATIONS, 1, MAX_ITERATIONS),
    maxDelayMs: MAX_DELAY_MS
  };
}

function clampIterations(value, maximum = MAX_ITERATIONS) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < 1) {
    return 1;
  }
  return Math.min(parsed, Math.min(Math.max(Number(maximum) || DEFAULT_MAX_ITERATIONS, 1), MAX_ITERATIONS));
}

function clampDelayMs(value, maximum = MAX_DELAY_MS) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return 0;
  }
  return Math.min(Math.trunc(parsed), MAX_DELAY_MS, Math.max(0, Number(maximum) || 0));
}

module.exports = {
  DEFAULT_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  DEFAULT_MAX_ITERATIONS,
  MAX_ITERATIONS,
  MAX_DELAY_MS,
  getSimulatorLimits,
  clampIterations,
  clampDelayMs
};
