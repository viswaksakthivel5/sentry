import React from 'react';
import { EyeOff, Lock, ShieldCheck, X } from 'lucide-react';
import { SecurityColumn } from '../components/SecurityColumn';
import {
  PersistentRestriction,
  SecurityActivityRecord,
  SIPEvidence,
  TaskContract,
  ToolTraceItem,
} from '../types';
import { BackendSecurityEvent, RobotState } from '../types/robot';

interface SecurityDetailsDrawerProps {
  open: boolean;
  closeButtonRef: React.RefObject<HTMLButtonElement | null>;
  gatewayHealthy: boolean;
  sessionFrozen: boolean;
  robotState: RobotState;
  selectedTask: TaskContract | null;
  selectedTrace: ToolTraceItem | null;
  selectedEvidence: SIPEvidence | null;
  restrictions: PersistentRestriction[];
  recentSecurityEvents: BackendSecurityEvent[];
  recentActivityRecords: SecurityActivityRecord[];
  isSynthesisSupported: boolean;
  availableVoices: SpeechSynthesisVoice[];
  selectedVoiceURI: string;
  onVoiceURIChange: (uri: string) => void;
  onClose: () => void;
  onNavigateEvidence: () => void;
  onNavigateSecurity: () => void;
}

export const SecurityDetailsDrawer: React.FC<SecurityDetailsDrawerProps> = ({
  open,
  closeButtonRef,
  gatewayHealthy,
  sessionFrozen,
  robotState,
  selectedTask,
  selectedTrace,
  selectedEvidence,
  restrictions,
  recentSecurityEvents,
  recentActivityRecords,
  isSynthesisSupported,
  availableVoices,
  selectedVoiceURI,
  onVoiceURIChange,
  onClose,
  onNavigateEvidence,
  onNavigateSecurity,
}) => {
  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Security Details and Evidence"
      className="fixed inset-0 z-50 flex justify-end"
    >
      <div
        className="fixed inset-0 bg-black/70 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className="relative z-10 w-full max-w-md glass-panel border-l border-white/15 flex flex-col h-full">
        <div className="h-14 px-5 border-b border-white/[0.08] flex items-center justify-between shrink-0">
          <div className="flex items-center space-x-2 text-sm font-semibold text-[#F8F8FA]">
            <ShieldCheck className="w-4 h-4 text-[#FF304C]" aria-hidden="true" />
            <span>Security Details & Evidence</span>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Close security details drawer"
            className="p-1.5 rounded-lg text-[#A7A7B5] hover:text-[#F8F8FA]"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          {selectedTrace && (
            <div className="p-4 rounded-2xl bg-black/40 border border-white/10 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-[#F8F8FA]">
                  {selectedTrace.tool_id}.{selectedTrace.operation}
                </span>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                    selectedTrace.decision === 'ALLOW'
                      ? 'bg-white/5 text-[#F8F8FA] border-white/15'
                      : 'bg-[#FF304C]/20 text-[#FF304C] border-[#FF304C]/50'
                  }`}
                >
                  {selectedTrace.decision}
                </span>
              </div>
              <div className="font-mono text-[11px] text-[#A7A7B5] space-y-1">
                <div>Action ID: {selectedTrace.action_id}</div>
                <div>Reason: {selectedTrace.reason_code}</div>
                <div>Executed: {selectedTrace.executed ? 'YES' : 'NO (Blocked)'}</div>
              </div>
              {selectedTrace.mdc_withheld_fields &&
                selectedTrace.mdc_withheld_fields.length > 0 && (
                  <div className="flex items-center space-x-1.5 text-[11px] text-[#A7A7B5]">
                    <EyeOff className="w-3.5 h-3.5 text-[#FF304C]" />
                    <span>
                      MDC withheld: {selectedTrace.mdc_withheld_fields.join(', ')}
                    </span>
                  </div>
                )}
              {selectedEvidence && (
                <div className="pt-2 border-t border-white/10 space-y-2 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-[#F8F8FA] font-semibold">
                      SIP {selectedEvidence.evidence_id}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigateEvidence();
                      }}
                      className="text-[10.5px] text-[#FF304C] hover:underline"
                    >
                      Open Evidence View
                    </button>
                  </div>
                  <div className="text-[#A7A7B5]">
                    Verdict: {selectedEvidence.verification_verdict || 'VERIFIED'}
                  </div>
                  <pre className="p-2 rounded-xl bg-black/50 border border-white/10 text-[10px] overflow-x-auto text-[#A7A7B5]">
                    {JSON.stringify(
                      {
                        before: selectedEvidence.before_state,
                        after: selectedEvidence.after_state,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* Embedded SecurityColumn inside Drawer for laptop/tablet/mobile (< xl) */}
          <div className="xl:hidden">
            <SecurityColumn
              gatewayHealthy={gatewayHealthy}
              sessionFrozen={sessionFrozen}
              robotState={robotState}
              selectedTask={selectedTask}
              restrictions={restrictions}
              recentBackendEvents={recentSecurityEvents}
              recentActivityRecords={recentActivityRecords}
              onViewAllSecurity={() => {
                onClose();
                onNavigateSecurity();
              }}
              onInspectDetails={() => {}}
            />
          </div>

          {selectedTask && (
            <div className="hidden xl:block p-4 rounded-2xl bg-black/40 border border-white/10 space-y-1.5 font-mono text-[11px]">
              <div className="text-[#F8F8FA] font-sans font-semibold text-xs flex items-center space-x-1.5">
                <Lock className="w-3.5 h-3.5 text-[#FF304C]" aria-hidden="true" />
                <span>Task Scope ({selectedTask.task_id})</span>
              </div>
              <div className="text-[#A7A7B5]">
                Tools: {selectedTask.permitted_tools.join(', ')}
              </div>
              <div className="text-[#A7A7B5]">
                Ops: {selectedTask.permitted_operations.join(', ')}
              </div>
              <div className="text-[#A7A7B5]">
                Budget: {selectedTask.action_count} / {selectedTask.action_budget}
              </div>
            </div>
          )}

          {isSynthesisSupported && availableVoices.length > 0 && (
            <div className="p-4 rounded-2xl bg-black/40 border border-white/10 space-y-2 text-xs">
              <label
                htmlFor="voice-selector"
                className="block text-[#F8F8FA] font-semibold"
              >
                Assistant Voice Profile
              </label>
              <select
                id="voice-selector"
                aria-label="Select assistant voice"
                value={selectedVoiceURI}
                onChange={(e) => onVoiceURIChange(e.target.value)}
                className="w-full bg-[#0E0E14] border border-white/15 rounded-xl px-3 py-2 text-xs text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              >
                <option value="">Auto (Natural Adult English)</option>
                {availableVoices.map((v) => (
                  <option key={v.voiceURI} value={v.voiceURI}>
                    {v.name} ({v.lang})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
};
