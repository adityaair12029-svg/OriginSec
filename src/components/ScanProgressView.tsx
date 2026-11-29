import React from 'react';
import { CheckCircle2, Circle, Loader2, XCircle, Ban, Terminal } from 'lucide-react';
import type { ScanStatus } from '../types/audit';
import { ORDERED_PROGRESS_STAGES } from '../lib/scanner/profiles';

export interface ActiveScanProgress {
  scanId: string;
  targetUrl: string;
  normalizedDomain: string;
  status: ScanStatus;
  currentStage: string;
  progressPercent: number;
  stagesLog: Array<{ stage: string; status: 'completed' | 'skipped' | 'failed'; detail: string; timestamp: string }>;
  error?: string;
}

interface ScanProgressViewProps {
  progress: ActiveScanProgress;
  onCancel: () => void;
  onBackHome: () => void;
}

export const ScanProgressView: React.FC<ScanProgressViewProps> = ({
  progress,
  onCancel,
  onBackHome,
}) => {
  const isTerminalFailure = progress.status === 'failed' || progress.status === 'cancelled';

  const completedNames = new Set(progress.stagesLog.filter((s) => s.status === 'completed').map((s) => s.stage));
  const failedNames = new Set(progress.stagesLog.filter((s) => s.status === 'failed').map((s) => s.stage));

  return (
    <main className="flex-1 max-w-3xl w-full mx-auto px-4 sm:px-6 py-12">
      <div className="rounded-2xl border border-[#E5E7EB] dark:border-white/[0.08] bg-white dark:bg-[#101115] p-6 sm:p-8 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#E5E7EB] dark:border-white/[0.08] pb-5">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-widest text-[#2F75C3] dark:text-[#2F71E3]">
              {progress.status.replace('_', ' ')}
            </p>
            <h1 className="text-xl sm:text-2xl font-bold text-[#0A0A0C] dark:text-white">
              Auditing {progress.normalizedDomain}
            </h1>
            <p className="text-xs font-mono text-[#5A606E] dark:text-[#9499A6] break-all">
              {progress.targetUrl} · ID: {progress.scanId}
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <span className="text-2xl font-bold tabular-nums text-[#0A0A0C] dark:text-white">
              {progress.progressPercent}%
            </span>
            {!isTerminalFailure && progress.status !== 'completed' && (
              <button
                type="button"
                onClick={onCancel}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-xs font-medium border border-[#E5E7EB] dark:border-white/[0.1] text-[#5A606E] dark:text-[#9499A6] hover:text-red-600 dark:hover:text-red-400 cursor-pointer"
              >
                <Ban className="w-3.5 h-3.5" />
                Cancel
              </button>
            )}
          </div>
        </div>

        {/* Progress Bar */}
        <div
          className="w-full h-2 rounded-full bg-[#F1F3F6] dark:bg-white/[0.08] overflow-hidden"
          role="progressbar"
          aria-valuenow={progress.progressPercent}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className={`h-full transition-all duration-300 ${
              isTerminalFailure ? 'bg-red-500' : 'bg-[#2F75C3] dark:bg-[#2F71E3]'
            }`}
            style={{ width: `${progress.progressPercent}%` }}
          />
        </div>

        {/* Error Box if failed/cancelled */}
        {isTerminalFailure && (
          <div
            role="alert"
            className="rounded-xl border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-4 space-y-3"
          >
            <div className="flex items-center gap-2 text-red-700 dark:text-red-300 font-semibold text-sm">
              <XCircle className="w-4 h-4 shrink-0" />
              <span>{progress.status === 'cancelled' ? 'Scan cancelled' : 'Scan could not be completed'}</span>
            </div>
            <p className="text-sm text-red-700/90 dark:text-red-300/90">
              {progress.error || 'The scan was stopped before generating a report.'}
            </p>
            <button
              type="button"
              onClick={onBackHome}
              className="px-4 py-2 rounded-full text-xs font-semibold bg-[#2F75C3] dark:bg-[#2F71E3] text-white cursor-pointer"
            >
              Return to Scanner
            </button>
          </div>
        )}

        {/* Stage Checklist */}
        <div className="space-y-2.5">
          {ORDERED_PROGRESS_STAGES.map((stageName) => {
            const isCompleted = completedNames.has(stageName);
            const isFailed = failedNames.has(stageName);
            const isActive = !isTerminalFailure && progress.currentStage === stageName && !isCompleted;
            const logEntry = progress.stagesLog.find((s) => s.stage === stageName);

            return (
              <div
                key={stageName}
                className="flex items-start justify-between gap-4 py-2 border-b border-[#E5E7EB] dark:border-white/[0.06] last:border-b-0"
              >
                <div className="flex items-center gap-3 min-w-0">
                  {isFailed ? (
                    <XCircle className="w-4 h-4 text-red-500 shrink-0" />
                  ) : isCompleted ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  ) : isActive ? (
                    <Loader2 className="w-4 h-4 text-[#2F75C3] dark:text-[#2F71E3] animate-spin shrink-0" />
                  ) : (
                    <Circle className="w-4 h-4 text-[#D1D5DB] dark:text-white/[0.2] shrink-0" />
                  )}
                  <div className="min-w-0">
                    <p
                      className={`text-sm font-medium ${
                        isCompleted || isActive
                          ? 'text-[#0A0A0C] dark:text-white'
                          : 'text-[#5A606E] dark:text-[#9499A6]'
                      }`}
                    >
                      {stageName}
                    </p>
                    {logEntry && (
                      <p className="text-xs text-[#5A606E] dark:text-[#9499A6] truncate">
                        {logEntry.detail}
                      </p>
                    )}
                  </div>
                </div>
                <span className="text-[11px] font-mono text-[#5A606E] dark:text-[#9499A6] shrink-0">
                  {isFailed ? 'Failed' : isCompleted ? 'Done' : isActive ? 'Running' : 'Pending'}
                </span>
              </div>
            );
          })}
        </div>

        {/* Live Audit Terminal */}
        <section
          aria-label="Live Audit Terminal"
          className="rounded-xl border border-[#E5E7EB] dark:border-white/[0.1] bg-[#0B0C10] text-[#D8DCE6] overflow-hidden"
        >
          <div className="flex items-center justify-between px-4 py-2.5 border-b border-white/[0.08] bg-[#11131A]">
            <span className="inline-flex items-center gap-2 text-[11px] font-mono font-semibold uppercase tracking-wider text-[#9499A6]">
              <Terminal className="w-3.5 h-3.5 text-[#2F71E3]" />
              Live DAST Probe Stream
            </span>
            <span className="text-[11px] font-mono text-[#6B7280] tabular-nums">
              {progress.stagesLog.length} event{progress.stagesLog.length === 1 ? '' : 's'}
            </span>
          </div>
          <div className="p-4 max-h-48 overflow-y-auto font-mono text-xs space-y-1.5 leading-relaxed">
            <div className="text-[#9499A6]">
              <span className="text-[#5C98FF]">[originsec]</span> Initializing authorized DAST probes for{' '}
              <span className="text-white">{progress.normalizedDomain}</span>
            </div>
            {progress.stagesLog.map((entry, i) => (
              <div key={`${entry.stage}-${i}`} className="flex items-start gap-2">
                <span className="text-[#6B7280] shrink-0 tabular-nums">
                  {new Date(entry.timestamp).toLocaleTimeString([], { hour12: false })}
                </span>
                <span
                  className={
                    entry.status === 'failed'
                      ? 'text-red-400 shrink-0'
                      : entry.status === 'skipped'
                        ? 'text-amber-400 shrink-0'
                        : 'text-emerald-400 shrink-0'
                  }
                >
                  [{entry.status === 'failed' ? 'ERR' : entry.status === 'skipped' ? 'SKIP' : 'OK'}]
                </span>
                <span className="text-[#E5E7EB] break-all">
                  {entry.stage}: <span className="text-[#9499A6]">{entry.detail}</span>
                </span>
              </div>
            ))}
            {!isTerminalFailure && progress.status !== 'completed' && (
              <div className="text-[#5C98FF] animate-pulse">
                &gt; {progress.currentStage}...
              </div>
            )}
          </div>
        </section>
      </div>
    </main>
  );
};
