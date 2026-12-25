import type { Page } from 'playwright-core';
import type { CheckResult, PageDiagnostics, ScenarioId } from './types.js';

const OFFLINE_KEYWORDS = [
  'offline',
  'no internet',
  'no connection',
  'connection lost',
  'network error',
  'reconnecting',
  'disconnected',
  'unable to connect',
  'нет интернета',
  'нет соединения',
  'офлайн',
  'оффлайн',
  'потеряно соединение',
  'переподключение',
];

const RETRY_KEYWORDS = [
  'retry',
  'try again',
  'reconnect',
  'reload',
  'refresh',
  'повторить',
  'попробовать снова',
  'переподключиться',
  'обновить',
];

export async function collectPageDiagnostics(page: Page): Promise<PageDiagnostics> {
  try {
    return await page.evaluate(
      async ({ offlineKeywords, retryKeywords }) => {
        const title = document.title || '';
        const body = document.body;
        const rawText = (body?.innerText || '').trim();
        const lowerText = rawText.toLowerCase();

        // Count visible meaningful DOM elements
        let visibleElementsCount = 0;
        if (body) {
          const nodes = body.querySelectorAll('h1,h2,h3,p,button,a,input,section,article,main,div,span,li,table');
          for (const el of nodes) {
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            if (
              style.display !== 'none' &&
              style.visibility !== 'hidden' &&
              parseFloat(style.opacity || '1') > 0 &&
              rect.width > 0 &&
              rect.height > 0
            ) {
              visibleElementsCount++;
              if (visibleElementsCount >= 300) break;
            }
          }
        }

        // Detect Chrome built-in offline error page
        const isBrowserErrorPage =
          window.location.href.startsWith('chrome-error://') ||
          lowerText.includes('err_internet_disconnected') ||
          lowerText.includes('no internet') && !!document.querySelector('#main-frame-error, .interstitial-wrapper');

        const isBlankScreen = isBrowserErrorPage || (rawText.length < 10 && visibleElementsCount < 3);

        // Detect offline/error UI messaging
        const offlineIndicatorMatches: string[] = [];
        if (!isBrowserErrorPage) {
          for (const kw of offlineKeywords) {
            if (lowerText.includes(kw)) {
              offlineIndicatorMatches.push(kw);
            }
          }
          const alertNodes = document.querySelectorAll(
            '[role="alert"], [role="status"], [data-offline], .offline-banner, .network-status'
          );
          for (const node of alertNodes) {
            const style = window.getComputedStyle(node);
            const txt = (node.textContent || '').trim().toLowerCase();
            if (style.display !== 'none' && style.visibility !== 'hidden' && txt.length > 0) {
              for (const kw of offlineKeywords) {
                if (txt.includes(kw) && !offlineIndicatorMatches.includes(kw)) {
                  offlineIndicatorMatches.push(kw);
                }
              }
            }
          }
        }

        // Detect visible retry controls
        let hasRetryControl = false;
        if (!isBrowserErrorPage) {
          const buttons = document.querySelectorAll('button, [role="button"], a');
          for (const btn of buttons) {
            const style = window.getComputedStyle(btn);
            const rect = btn.getBoundingClientRect();
            if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0) continue;
            const txt = (btn.textContent || '').trim().toLowerCase();
            if (retryKeywords.some((kw) => txt.includes(kw))) {
              hasRetryControl = true;
              break;
            }
          }
        }

        // Detect visible spinners / loading indicators that might be stuck
        let stuckLoaderCount = 0;
        const loaderSelectors = [
          '[aria-busy="true"]',
          '[role="progressbar"]',
          '.spinner',
          '.loader',
          '.loading',
          '[data-loading="true"]',
        ];
        const loaderEls = document.querySelectorAll(loaderSelectors.join(','));
        for (const el of loaderEls) {
          const style = window.getComputedStyle(el);
          const rect = el.getBoundingClientRect();
          if (
            style.display !== 'none' &&
            style.visibility !== 'hidden' &&
            parseFloat(style.opacity || '1') > 0 &&
            rect.width > 0 &&
            rect.height > 0
          ) {
            stuckLoaderCount++;
          }
        }

        // Check Service Worker registrations
        let hasServiceWorker = false;
        try {
          if ('serviceWorker' in navigator) {
            const regs = await navigator.serviceWorker.getRegistrations();
            hasServiceWorker = regs.length > 0 || Boolean(navigator.serviceWorker.controller);
          }
        } catch {
          hasServiceWorker = false;
        }

        // Check Cache Storage
        let cacheStorageEntries = 0;
        try {
          if ('caches' in window) {
            const keys = await window.caches.keys();
            for (const key of keys) {
              const cache = await window.caches.open(key);
              const reqs = await cache.keys();
              cacheStorageEntries += reqs.length;
            }
          }
        } catch {
          cacheStorageEntries = 0;
        }

        return {
          title,
          bodyTextLength: rawText.length,
          visibleElementsCount,
          isBlankScreen,
          hasOfflineIndicator: offlineIndicatorMatches.length > 0,
          offlineIndicatorMatches: offlineIndicatorMatches.slice(0, 5),
          hasRetryControl,
          stuckLoaderCount,
          hasServiceWorker,
          cacheStorageEntries,
          domReadyState: document.readyState,
        };
      },
      { offlineKeywords: OFFLINE_KEYWORDS, retryKeywords: RETRY_KEYWORDS }
    );
  } catch {
    return {
      title: '',
      bodyTextLength: 0,
      visibleElementsCount: 0,
      isBlankScreen: true,
      hasOfflineIndicator: false,
      offlineIndicatorMatches: [],
      hasRetryControl: false,
      stuckLoaderCount: 0,
      hasServiceWorker: false,
      cacheStorageEntries: 0,
      domReadyState: 'unavailable',
    };
  }
}

export interface EvaluateScenarioInput {
  scenarioId: ScenarioId;
  diagnosticsDuringFault: PageDiagnostics;
  diagnosticsAfterRecovery: PageDiagnostics;
  pageErrors: string[];
  consoleErrors: string[];
  recoveredCleanly: boolean;
  offlineReloadSucceeded?: boolean;
}

export function evaluateScenario(input: EvaluateScenarioInput): {
  score: number;
  status: 'pass' | 'warn' | 'fail';
  checks: CheckResult[];
  recommendations: string[];
} {
  const {
    scenarioId,
    diagnosticsDuringFault,
    diagnosticsAfterRecovery,
    pageErrors,
    consoleErrors,
    recoveredCleanly,
    offlineReloadSucceeded,
  } = input;

  const checks: CheckResult[] = [];
  const recommendations: string[] = [];
  let score = 100;

  const applyCheck = (check: CheckResult, recommendation?: string) => {
    checks.push(check);
    if (!check.passed) {
      score -= check.scoreImpact;
      if (recommendation) recommendations.push(recommendation);
    }
  };

  // 1. No uncaught runtime exceptions
  applyCheck(
    {
      id: 'no-uncaught-exceptions',
      label: 'No uncaught JS exceptions',
      passed: pageErrors.length === 0,
      severity: 'critical',
      detail:
        pageErrors.length === 0
          ? 'Zero uncaught page errors'
          : `${pageErrors.length} uncaught exception(s): ${pageErrors[0].slice(0, 120)}`,
      scoreImpact: Math.min(35, pageErrors.length * 18),
    },
    'Wrap network/fetch calls in try/catch and add global error boundaries so network faults never crash the UI.'
  );

  // 2. UI stays rendered (no blank screen during fault)
  if (scenarioId === 'offline-reload') {
    const survivedOfflineReload = Boolean(offlineReloadSucceeded) && !diagnosticsDuringFault.isBlankScreen;
    applyCheck(
      {
        id: 'offline-reload-shell',
        label: 'App shell loads while offline',
        passed: survivedOfflineReload,
        severity: 'critical',
        detail: survivedOfflineReload
          ? `Rendered offline shell (${diagnosticsDuringFault.bodyTextLength} chars)`
          : 'Reload while offline failed or showed browser error page',
        scoreImpact: 35,
      },
      'Register a Service Worker and precache the app shell + an offline fallback page to support offline reloads.'
    );

    applyCheck(
      {
        id: 'service-worker-cache',
        label: 'Service Worker & Cache API present',
        passed: diagnosticsDuringFault.hasServiceWorker || diagnosticsAfterRecovery.hasServiceWorker,
        severity: 'warning',
        detail:
          diagnosticsDuringFault.hasServiceWorker || diagnosticsAfterRecovery.hasServiceWorker
            ? `Active Service Worker detected (${Math.max(
                diagnosticsDuringFault.cacheStorageEntries,
                diagnosticsAfterRecovery.cacheStorageEntries
              )} cached entries)`
            : 'No active Service Worker detected',
        scoreImpact: 20,
      },
      'Add a Service Worker (e.g., Workbox or custom SW) to cache static assets and API responses.'
    );
  } else {
    applyCheck(
      {
        id: 'no-blank-screen',
        label: 'No blank screen or broken layout under fault',
        passed: !diagnosticsDuringFault.isBlankScreen,
        severity: 'critical',
        detail: !diagnosticsDuringFault.isBlankScreen
          ? `UI intact (${diagnosticsDuringFault.visibleElementsCount} visible nodes)`
          : 'Page went blank or rendered browser error screen during fault',
        scoreImpact: 35,
      },
      'Preserve last-known UI state or show a friendly fallback layout instead of clearing the DOM on network failure.'
    );
  }

  // 3. Offline / degraded UX feedback (primarily for outage & unstable scenarios)
  if (scenarioId === 'outage' || scenarioId === 'unstable') {
    const goodUx = diagnosticsDuringFault.hasOfflineIndicator || diagnosticsDuringFault.hasRetryControl;
    applyCheck(
      {
        id: 'offline-ux-feedback',
        label: 'Clear offline / degraded-network UX feedback',
        passed: goodUx,
        severity: 'warning',
        detail: goodUx
          ? `Detected UX signals (${[
              ...diagnosticsDuringFault.offlineIndicatorMatches,
              ...(diagnosticsDuringFault.hasRetryControl ? ['retry-control'] : []),
            ].join(', ')})`
          : 'No visible offline banner, status message, or retry button detected',
        scoreImpact: 15,
      },
      'Listen to window "offline"/"online" events and failed fetch states to display an offline banner and a manual Retry button.'
    );
  }

  // 4. No stuck loaders after recovery
  applyCheck(
    {
      id: 'no-stuck-loaders',
      label: 'No stuck loading spinners after recovery',
      passed: diagnosticsAfterRecovery.stuckLoaderCount === 0,
      severity: 'warning',
      detail:
        diagnosticsAfterRecovery.stuckLoaderCount === 0
          ? 'All loading indicators cleared'
          : `${diagnosticsAfterRecovery.stuckLoaderCount} visible loader(s) remained stuck after network recovery`,
      scoreImpact: 15,
    },
    'Always reset loading flags inside finally{} blocks and add AbortController timeouts to fetch requests.'
  );

  // 5. Clean recovery after network returns
  applyCheck(
    {
      id: 'clean-recovery',
      label: 'Recovers cleanly when network is restored',
      passed: recoveredCleanly && !diagnosticsAfterRecovery.isBlankScreen,
      severity: 'critical',
      detail:
        recoveredCleanly && !diagnosticsAfterRecovery.isBlankScreen
          ? 'Application recovered cleanly with content rendered'
          : 'Application did not cleanly recover once connectivity returned',
      scoreImpact: 25,
    },
    'Automatically re-sync data on the "online" event or implement exponential backoff retries so the app self-heals.'
  );

  // 6. Console error hygiene (non-network app errors)
  const nonNetworkConsoleErrors = consoleErrors.filter(
    (msg) =>
      !msg.toLowerCase().includes('err_internet_disconnected') &&
      !msg.toLowerCase().includes('err_connection_reset') &&
      !msg.toLowerCase().includes('err_name_not_resolved') &&
      !msg.toLowerCase().includes('err_failed') &&
      !msg.toLowerCase().includes('err_aborted') &&
      !msg.toLowerCase().includes('err_timed_out') &&
      !msg.toLowerCase().includes('failed to load resource')
  );

  applyCheck(
    {
      id: 'console-hygiene',
      label: 'Clean application console (no unhandled error logs)',
      passed: nonNetworkConsoleErrors.length === 0,
      severity: 'info',
      detail:
        nonNetworkConsoleErrors.length === 0
          ? 'No unexpected application console errors'
          : `${nonNetworkConsoleErrors.length} app console error(s): ${nonNetworkConsoleErrors[0].slice(0, 100)}`,
      scoreImpact: Math.min(10, nonNetworkConsoleErrors.length * 5),
    },
    'Handle expected network errors gracefully without spamming unhandled console errors.'
  );

  score = Math.max(0, Math.min(100, Math.round(score)));
  const status: 'pass' | 'warn' | 'fail' = score >= 80 ? 'pass' : score >= 55 ? 'warn' : 'fail';

  return { score, status, checks, recommendations };
}

export function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 65) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}
