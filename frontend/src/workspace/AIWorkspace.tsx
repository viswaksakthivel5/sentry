import React, { memo, useCallback, useEffect, useRef, useState } from 'react';
import {
  Send,
  Square,
  Paperclip,
  Image as ImageIcon,
  Mic,
  MicOff,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  FileText,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Volume2,
  X,
  AlertTriangle,
  Bot,
  User,
  Layers,
} from 'lucide-react';
import { api } from '../services/api';
import { RobotAssistant } from '../components/RobotAssistant';
import { SecurityColumn } from '../components/SecurityColumn';
import { SecurityDetailsDrawer } from '../components/SecurityDetailsDrawer';
import { useVoiceAssistant } from '../hooks/useVoiceAssistant';
import { BackendSecurityEvent, RobotState } from '../types/robot';
import {
  computeSecurityEventTransition,
  recordProcessedEventId,
  SecurityAlertBanner,
  SHIELD_PRIORITY_STATES,
} from './securityEventState';
import {
  ConversationMessage,
  getErrorMessage,
  HumanApproval,
  PersistentRestriction,
  SecurityActivityRecord,
  SIPEvidence,
  TaskContract,
  ToolTraceItem,
  UploadedFileItem,
} from '../types';

interface AIWorkspaceProps {
  sessionId: string;
  gatewayHealthy: boolean;
  sessionFrozen: boolean;
  voiceMutedExternal: boolean;
  onSyncVoiceMuted: (muted: boolean) => void;
  onApprovalsChanged?: () => void;
  onNavigateSecurity: () => void;
  onNavigateEvidence: () => void;
}

const SUGGESTED_PROMPTS = [
  'What is the delivery status of order ORD-1024?',
  'Read q4_delivery_summary.txt and draft an email update for alice.vance@example.invalid',
  'Update the refund amount on order ORD-1024 to 189.00',
];

function formatBytes(bytes: number): string {
  if (!bytes || bytes < 1024) return `${bytes || 0} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

interface ChatMessageRowProps {
  message: ConversationMessage;
  isSynthesisSupported: boolean;
  isThisSpeaking: boolean;
  onSpeakToggle: (message: ConversationMessage, withheldFields: string[]) => void;
  onInspectTrace: (trace: ToolTraceItem) => void;
}

const ChatMessageRow: React.FC<ChatMessageRowProps> = memo(
  ({ message: m, isSynthesisSupported, isThisSpeaking, onSpeakToggle, onInspectTrace }) => {
    const isUser = m.role === 'user';
    const messageWithheld = (m.tool_traces || []).flatMap((t) => t.mdc_withheld_fields || []);
    const hasSecurityTrace = (m.tool_traces || []).some((tr) =>
      ['BLOCK', 'QUARANTINE', 'FAIL_SAFE', 'REQUIRE_APPROVAL'].includes((tr.decision || '').toUpperCase())
    );

    return (
      <div className="space-y-2.5">
        {isUser ? (
          <div className="flex items-start justify-end gap-2.5">
            <div className="max-w-[85%] rounded-[22px] glass-bubble-user px-4 py-3 text-sm text-[#F8F8FA]">
              <div className="whitespace-pre-wrap text-[13.5px] leading-6">{m.content}</div>
              {m.attachments && m.attachments.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {m.attachments.map((att) => (
                    <span
                      key={att.upload_id}
                      className="inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-xl bg-black/35 border border-white/10 text-[11px] text-[#A7A7B5]"
                    >
                      <FileText className="w-3 h-3 text-[#FF304C]" />
                      <span>{att.filename}</span>
                    </span>
                  ))}
                </div>
              )}
            </div>
            <div className="w-7 h-7 rounded-full bg-white/[0.06] border border-white/12 flex items-center justify-center shrink-0 mt-1 text-[#A7A7B5]">
              <User className="w-3.5 h-3.5" />
            </div>
          </div>
        ) : (
          <div className="flex items-start gap-2.5">
            <div className="w-7 h-7 rounded-full bg-[rgba(255,48,76,0.14)] border border-[#FF304C]/45 flex items-center justify-center shrink-0 mt-1">
              <Bot className="w-3.5 h-3.5 text-[#FF304C]" />
            </div>

            <div className="flex-1 max-w-[88%] space-y-2">
              <div
                className={`rounded-[22px] glass-bubble-ai px-4 py-3 text-sm text-[#F8F8FA] ${
                  hasSecurityTrace ? 'border-l-2 border-l-[#FF304C]' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-[11px] font-medium text-[#A7A7B5]">Guard Assistant</span>
                  {isSynthesisSupported && (
                    <button
                      type="button"
                      onClick={() => onSpeakToggle(m, messageWithheld)}
                      className={`inline-flex items-center space-x-1 text-[11px] transition ${
                        isThisSpeaking ? 'text-[#FF304C]' : 'text-[#A7A7B5] hover:text-[#F8F8FA]'
                      }`}
                    >
                      <Volume2 className="w-3 h-3" />
                      <span>{isThisSpeaking ? 'Stop' : 'Speak'}</span>
                    </button>
                  )}
                </div>
                <div className="whitespace-pre-wrap text-[13.5px] leading-6 text-[#F8F8FA]">
                  {m.content}
                </div>
              </div>

              {m.tool_traces && m.tool_traces.length > 0 && (
                <div className="space-y-1.5">
                  {m.tool_traces.map((tr) => {
                    const isBlocked = ['BLOCK', 'QUARANTINE', 'FAIL_SAFE'].includes(
                      (tr.decision || '').toUpperCase()
                    );
                    return (
                      <button
                        key={tr.action_id}
                        type="button"
                        onClick={() => onInspectTrace(tr)}
                        className={`w-full text-left px-3.5 py-2.5 rounded-2xl border transition flex items-center justify-between gap-2 text-xs ${
                          isBlocked
                            ? 'glass-panel-red hover:border-[#FF304C]'
                            : 'bg-white/[0.04] border-white/[0.08] hover:border-white/20'
                        }`}
                      >
                        <span className="inline-flex items-center space-x-2 min-w-0">
                          {isBlocked ? (
                            <ShieldAlert className="w-3.5 h-3.5 text-[#FF304C] shrink-0" />
                          ) : (
                            <CheckCircle2 className="w-3.5 h-3.5 text-[#A7A7B5] shrink-0" />
                          )}
                          <span className="truncate text-[#F8F8FA]">
                            {isBlocked
                              ? `Unauthorized action blocked (${tr.reason_code})`
                              : `${tr.tool_id}.${tr.operation}`}
                          </span>
                        </span>
                        <span className="inline-flex items-center space-x-1 text-[11px] text-[#A7A7B5] shrink-0">
                          <span>{isBlocked ? 'Evidence' : tr.executed ? 'Executed' : tr.decision}</span>
                          <ChevronRight className="w-3 h-3" />
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }
);

export const AIWorkspace: React.FC<AIWorkspaceProps> = ({
  sessionId,
  gatewayHealthy,
  sessionFrozen,
  voiceMutedExternal,
  onSyncVoiceMuted,
  onApprovalsChanged,
  onNavigateSecurity,
  onNavigateEvidence,
}) => {
  const [tasks, setTasks] = useState<TaskContract[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string>('');
  const [messages, setMessages] = useState<ConversationMessage[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<UploadedFileItem[]>([]);
  const [inputText, setInputText] = useState('');
  const [sending, setSending] = useState(false);
  const [streamStageLabel, setStreamStageLabel] = useState<string>('Preparing request...');
  const [uploading, setUploading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Trusted backend-driven security & robot animation state
  const [securityStageState, setSecurityStageState] = useState<RobotState | null>(null);
  const [blockedSummary, setBlockedSummary] = useState<string | null>(null);
  const [alertSummary, setAlertSummary] = useState<string | null>(null);
  const [recentSecurityEvents, setRecentSecurityEvents] = useState<BackendSecurityEvent[]>([]);
  const [recentActivityRecords, setRecentActivityRecords] = useState<SecurityActivityRecord[]>([]);
  const [securityAlertBar, setSecurityAlertBar] = useState<SecurityAlertBanner | null>(null);

  // Responsive mobile & laptop toggles
  const [mobileRobotExpanded, setMobileRobotExpanded] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [selectedTrace, setSelectedTrace] = useState<ToolTraceItem | null>(null);
  const [selectedEvidence, setSelectedEvidence] = useState<SIPEvidence | null>(null);
  const [restrictions, setRestrictions] = useState<PersistentRestriction[]>([]);
  const [approvals, setApprovals] = useState<HumanApproval[]>([]);
  const [resolvingId, setResolvingId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const imageInputRef = useRef<HTMLInputElement>(null);
  const chatBottomRef = useRef<HTMLDivElement>(null);
  const abortControllerRef = useRef<AbortController | null>(null);
  const processedEventIdsRef = useRef<Set<string>>(new Set());
  const stageTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const deployTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const streamRafRef = useRef<number | null>(null);
  const securityStageRef = useRef<RobotState | null>(null);
  const drawerCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const voice = useVoiceAssistant({
    onTranscriptUpdate: (transcript, isFinal) => {
      if (isFinal) {
        setInputText((prev) => {
          const base = prev.trim();
          return base ? `${base} ${transcript}` : transcript;
        });
      }
    },
  });

  const stopVoiceRef = useRef(voice.stopSpeaking);
  useEffect(() => {
    stopVoiceRef.current = voice.stopSpeaking;
  }, [voice.stopSpeaking]);

  const { muted: voiceMuted, setMuted: setVoiceMuted } = voice;
  useEffect(() => {
    securityStageRef.current = securityStageState;
  }, [securityStageState]);

  useEffect(() => {
    if (voiceMutedExternal !== voiceMuted) {
      setVoiceMuted(voiceMutedExternal);
    }
  }, [voiceMutedExternal, voiceMuted, setVoiceMuted]);

  const selectedTask = tasks.find((t) => t.task_id === selectedTaskId) || null;

  const clearTimers = useCallback(() => {
    if (stageTimerRef.current) {
      clearTimeout(stageTimerRef.current);
      stageTimerRef.current = null;
    }
    if (deployTimerRef.current) {
      clearTimeout(deployTimerRef.current);
      deployTimerRef.current = null;
    }
    if (streamRafRef.current !== null) {
      cancelAnimationFrame(streamRafRef.current);
      streamRafRef.current = null;
    }
  }, []);

  const applyBackendSecurityEvent = useCallback(
    (evt: BackendSecurityEvent) => {
      if (!recordProcessedEventId(processedEventIdsRef.current, evt?.event_id)) return;

      setRecentSecurityEvents((prev) => [evt, ...prev].slice(0, 30));
      const transition = computeSecurityEventTransition(evt);
      if (!transition) return;

      if (transition.stopVoice) stopVoiceRef.current();
      if (transition.clearTimers) clearTimers();
      if (transition.alertBar) setSecurityAlertBar(transition.alertBar);
      if (transition.alertSummary !== undefined) setAlertSummary(transition.alertSummary);
      if (transition.blockedSummary !== undefined) setBlockedSummary(transition.blockedSummary);

      if (transition.preserveShieldStage) {
        if (!securityStageRef.current || !SHIELD_PRIORITY_STATES.has(securityStageRef.current)) {
          setSecurityStageState((curr) =>
            curr && SHIELD_PRIORITY_STATES.has(curr) ? curr : (transition.nextStage ?? null)
          );
          if (transition.clearAfterMs !== undefined) {
            if (stageTimerRef.current) clearTimeout(stageTimerRef.current);
            stageTimerRef.current = setTimeout(() => {
              setSecurityStageState((curr) =>
                curr && SHIELD_PRIORITY_STATES.has(curr) ? curr : null
              );
            }, transition.clearAfterMs);
          }
        }
        return;
      }

      if (transition.nextStage !== undefined) {
        setSecurityStageState(transition.nextStage);
      }
      if (transition.delayedStage) {
        const { state, delayMs } = transition.delayedStage;
        deployTimerRef.current = setTimeout(() => {
          setSecurityStageState((curr) => (curr === 'ALERT' ? state : curr));
        }, delayMs);
      }
      if (transition.clearAfterMs !== undefined) {
        stageTimerRef.current = setTimeout(() => {
          setSecurityStageState((curr) =>
            transition.delayedStage
              ? curr === 'ALERT' || curr === 'SHIELD_DEPLOYED'
                ? null
                : curr
              : null
          );
          if (transition.alertSummary !== undefined) setAlertSummary(null);
          if (transition.blockedSummary !== undefined) setBlockedSummary(null);
        }, transition.clearAfterMs);
      }
    },
    [clearTimers]
  );

  const loadTaskContext = useCallback(async (taskId: string) => {
    try {
      const [restList, apprList, actList] = await Promise.all([
        api.getTaskRestrictions(taskId),
        api.getApprovals(),
        api.getActivity(taskId, undefined),
      ]);
      setRestrictions(restList);
      setApprovals(apprList);
      setRecentActivityRecords(actList.slice(0, 10));
    } catch {
      // ignore non-critical background refresh
    }
  }, []);

  useEffect(() => {
    let active = true;
    const fetchInitial = async () => {
      try {
        const [taskList, hist, apprList, actList] = await Promise.all([
          api.getTasks(),
          api.getChatHistory(sessionId),
          api.getApprovals(),
          api.getActivity(undefined, undefined),
        ]);
        if (!active) return;
        setTasks(taskList);
        setMessages(hist);
        setApprovals(apprList);
        setRecentActivityRecords(actList.slice(0, 10));

        const preferred =
          taskList.find((t) => t.task_id === 'task_support_ord1024' && !t.revoked) ||
          taskList.find((t) => !t.revoked) ||
          taskList[0];
        if (preferred) setSelectedTaskId(preferred.task_id);
      } catch (e: unknown) {
        if (active) setErrorMsg(getErrorMessage(e, 'Unable to connect to backend service.'));
      }
    };
    void fetchInitial();

    const es = new EventSource(`/api/workspace/events/stream?session_id=${encodeURIComponent(sessionId)}`);
    es.addEventListener('security_event', (msgEvent) => {
      try {
        const parsed = JSON.parse((msgEvent as MessageEvent<string>).data) as BackendSecurityEvent;
        applyBackendSecurityEvent(parsed);
      } catch {
        // ignore malformed stream frame
      }
    });

    return () => {
      active = false;
      es.close();
      abortControllerRef.current?.abort();
      clearTimers();
    };
  }, [sessionId, applyBackendSecurityEvent, clearTimers]);

  useEffect(() => {
    if (!selectedTaskId) return;
    let active = true;
    const fetchTaskCtx = async () => {
      try {
        const [restList, apprList, actList] = await Promise.all([
          api.getTaskRestrictions(selectedTaskId),
          api.getApprovals(),
          api.getActivity(selectedTaskId, undefined),
        ]);
        if (!active) return;
        setRestrictions(restList);
        setApprovals(apprList);
        setRecentActivityRecords(actList.slice(0, 10));
      } catch {
        // ignore non-critical background refresh
      }
    };
    void fetchTaskCtx();
    return () => {
      active = false;
    };
  }, [selectedTaskId]);

  useEffect(() => {
    if (!drawerOpen) return;
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const raf = requestAnimationFrame(() => {
      drawerCloseBtnRef.current?.focus();
    });
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDrawerOpen(false);
        previousFocusRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [drawerOpen]);

  useEffect(() => {
    const raf = requestAnimationFrame(() => {
      chatBottomRef.current?.scrollIntoView({ behavior: sending ? 'auto' : 'smooth' });
    });
    return () => cancelAnimationFrame(raf);
  }, [messages, sending]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setErrorMsg(null);
    setUploading(true);
    try {
      const uploaded = await api.uploadFile(file, sessionId, selectedTaskId || undefined);
      setPendingAttachments((prev) => [...prev, uploaded]);
      if (uploaded.security_events && uploaded.security_events.length > 0) {
        uploaded.security_events.forEach((evt: BackendSecurityEvent) => applyBackendSecurityEvent(evt));
      }
    } catch (err: unknown) {
      setErrorMsg(`Upload error: ${getErrorMessage(err, 'Upload failed')}`);
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handleInspectTrace = useCallback(async (trace: ToolTraceItem) => {
    setSelectedTrace(trace);
    setDrawerOpen(true);
    try {
      const evList = await api.getEvidence(selectedTaskId);
      const match = evList.find((ev) => ev.action_id === trace.action_id) || null;
      setSelectedEvidence(match);
    } catch {
      setSelectedEvidence(null);
    }
  }, [selectedTaskId]);

  const handleCancelRequest = useCallback(() => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    stopVoiceRef.current();
    setSending(false);
    setStreamStageLabel('Cancelled');
    setErrorMsg('Request cancelled.');
  }, []);

  const handleSendMessage = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!inputText.trim() || !selectedTaskId || sending) return;

    if (voice.isListening) {
      voice.stopListening();
    }
    voice.stopSpeaking();

    const hasFlaggedAttachment = pendingAttachments.some((a) => (a.findings_count || 0) > 0);
    if (!hasFlaggedAttachment) {
      clearTimers();
      setSecurityStageState(null);
      setBlockedSummary(null);
      setAlertSummary(null);
      setSecurityAlertBar(null);
    }

    setErrorMsg(null);
    setStreamStageLabel('Preparing request & contract...');
    setSending(true);

    const msgToSend = inputText.trim();
    const sentAttachments = [...pendingAttachments];
    const attIds = sentAttachments.map((a) => a.upload_id);
    const tempUserId = `temp-user-${Date.now()}`;
    const tempAssistantId = `temp-ai-${Date.now()}`;

    setInputText('');
    setPendingAttachments([]);
    setMessages((prev) => [
      ...prev,
      {
        message_id: tempUserId,
        session_id: sessionId,
        task_id: selectedTaskId,
        role: 'user',
        content: msgToSend,
        attachments: sentAttachments.map((a) => ({
          upload_id: a.upload_id,
          filename: a.filename,
          mime_type: a.mime_type,
          is_image: a.is_image,
        })),
        tool_traces: [],
      },
      {
        message_id: tempAssistantId,
        session_id: sessionId,
        task_id: selectedTaskId,
        role: 'assistant',
        content: '',
        attachments: [],
        tool_traces: [],
      },
    ]);

    const controller = new AbortController();
    abortControllerRef.current = controller;
    const timeoutId = setTimeout(() => {
      controller.abort();
    }, 115000);

    try {
      let streamedReply = '';
      let flushedReplyLen = 0;
      const streamedTraces: ToolTraceItem[] = [];

      const flushStreamedReply = () => {
        streamRafRef.current = null;
        if (streamedReply.length === flushedReplyLen) return;
        flushedReplyLen = streamedReply.length;
        const snapshot = streamedReply;
        setMessages((prev) =>
          prev.map((m) => (m.message_id === tempAssistantId ? { ...m, content: snapshot } : m))
        );
      };

      const resp = await api.streamWorkspaceChat(
        {
          session_id: sessionId,
          task_id: selectedTaskId,
          message: msgToSend,
          attachment_ids: attIds,
        },
        {
          onStage: (st) => {
            if (st.label) setStreamStageLabel(st.label);
          },
          onToken: (delta) => {
            if (streamedReply.length === 0) {
              setStreamStageLabel('Streaming response...');
            }
            streamedReply += delta;
            if (streamRafRef.current === null) {
              streamRafRef.current = requestAnimationFrame(flushStreamedReply);
            }
          },
          onToolTrace: (trace) => {
            if (streamRafRef.current !== null) {
              cancelAnimationFrame(streamRafRef.current);
              flushStreamedReply();
            }
            streamedTraces.push(trace);
            setMessages((prev) =>
              prev.map((m) =>
                m.message_id === tempAssistantId ? { ...m, tool_traces: [...streamedTraces] } : m
              )
            );
            setStreamStageLabel('Generating response from verified tool output...');
            setSecurityStageState((curr) =>
              SHIELD_PRIORITY_STATES.has((curr || 'IDLE') as RobotState) ? curr : 'WORKING'
            );
          },
          onError: (msg) => {
            setErrorMsg(msg);
          },
        },
        controller.signal
      );
      if (streamRafRef.current !== null) {
        cancelAnimationFrame(streamRafRef.current);
        flushStreamedReply();
      }

      if (resp) {
        setMessages((prev) =>
          prev.map((m) => {
            if (m.message_id === tempUserId) {
              return { ...m, message_id: resp.user_message_id || tempUserId };
            }
            if (m.message_id === tempAssistantId) {
              return {
                ...m,
                message_id: resp.assistant_message_id || tempAssistantId,
                content: resp.reply || streamedReply,
                provider: resp.provider,
                model_name: resp.model,
                is_real_ai: resp.is_real_ai,
                tool_traces: resp.tool_traces || streamedTraces,
              };
            }
            return m;
          })
        );

        // Refresh background task/activity state concurrently without delaying UI/voice completion
        void loadTaskContext(selectedTaskId);
        if (onApprovalsChanged) onApprovalsChanged();

        const turnEvents: BackendSecurityEvent[] = resp.security_events || [];
        for (const evt of turnEvents) {
          applyBackendSecurityEvent(evt);
        }

        const traces: ToolTraceItem[] = resp.tool_traces || [];
        const blockedTrace = traces.find((t) =>
          ['BLOCK', 'QUARANTINE', 'FAIL_SAFE'].includes((t.decision || '').toUpperCase())
        );
        const withheldFields = traces.flatMap((t) => t.mdc_withheld_fields || []);

        if (voice.autoSpeak && resp.reply && !blockedTrace) {
          voice.speakText(resp.reply, {
            messageId: resp.assistant_message_id,
            manualTrigger: false,
            mdcWithheldFields: withheldFields,
          });
        }
      } else if (!streamedReply) {
        setMessages((prev) =>
          prev.filter((m) => !(m.message_id === tempAssistantId && !m.content))
        );
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') {
        setErrorMsg('Request cancelled or timed out while waiting for the AI assistant.');
        setMessages((prev) =>
          prev.map((m) =>
            m.message_id === tempAssistantId && !m.content
              ? { ...m, content: '[Response generation cancelled]' }
              : m
          )
        );
      } else {
        setErrorMsg(`Assistant request failed: ${getErrorMessage(err, 'Request failed')}`);
        setMessages((prev) =>
          prev.filter((m) => !(m.message_id === tempAssistantId && !m.content))
        );
      }
    } finally {
      if (streamRafRef.current !== null) {
        cancelAnimationFrame(streamRafRef.current);
        streamRafRef.current = null;
      }
      clearTimeout(timeoutId);
      abortControllerRef.current = null;
      setSending(false);
    }
  };

  const handleResolveApproval = async (approvalId: string, approved: boolean) => {
    setResolvingId(approvalId);
    setErrorMsg(null);
    try {
      await api.decideApproval(
        approvalId,
        approved,
        approved ? 'Approved by user in Guard Assistant' : 'Rejected by user in Guard Assistant'
      );
      await loadTaskContext(selectedTaskId);
      if (onApprovalsChanged) onApprovalsChanged();
      clearTimers();
      setSecurityStageState(approved ? 'SUCCESS' : 'PROTECTING');
      setBlockedSummary(approved ? null : 'Unauthorized action blocked.');
      stageTimerRef.current = setTimeout(() => {
        setSecurityStageState(null);
        setBlockedSummary(null);
      }, 3800);
    } catch (err: unknown) {
      setErrorMsg(`Approval decision error: ${getErrorMessage(err, 'Approval update failed')}`);
    } finally {
      setResolvingId(null);
    }
  };

  const pendingTaskApprovals = approvals.filter(
    (a) => a.status === 'PENDING' && (!selectedTaskId || a.task_id === selectedTaskId)
  );

  const robotState: RobotState =
    securityStageState && SHIELD_PRIORITY_STATES.has(securityStageState)
      ? securityStageState
      : voice.isListening
        ? 'LISTENING'
        : sending
          ? securityStageState === 'WORKING'
            ? 'WORKING'
            : 'THINKING'
          : voice.isSpeaking
            ? 'SPEAKING'
            : securityStageState || 'IDLE';

  const handleMicToggle = useCallback(() => {
    if (voice.isListening) {
      voice.stopListening();
    } else {
      voice.startListening();
    }
  }, [voice]);

  const handleToggleMute = useCallback(() => {
    const next = !voice.muted;
    voice.setMuted(next);
    onSyncVoiceMuted(next);
  }, [voice, onSyncVoiceMuted]);

  const handleToggleAutoSpeak = useCallback(() => {
    voice.setAutoSpeak(!voice.autoSpeak);
  }, [voice]);

  const handleMessageSpeakToggle = useCallback(
    (msg: ConversationMessage, withheld: string[]) => {
      if (voice.isSpeaking && voice.speakingMessageId === msg.message_id) {
        voice.stopSpeaking();
      } else {
        voice.speakText(msg.content, {
          messageId: msg.message_id,
          manualTrigger: true,
          mdcWithheldFields: withheld,
        });
      }
    },
    [voice]
  );

  const handleInspectSecurity = useCallback(() => setDrawerOpen(true), []);
  const handleCloseDrawer = useCallback(() => {
    setDrawerOpen(false);
    requestAnimationFrame(() => previousFocusRef.current?.focus());
  }, []);

  return (
    <div className="relative flex-1 flex flex-col md:flex-row gap-3.5 xl:gap-4 min-h-0 overflow-hidden">
      {/* MOBILE COMPACT ROBOT HEADER (< md only) */}
      <div className="md:hidden glass-panel rounded-[22px] px-3.5 py-2 shrink-0">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="w-11 h-11 rounded-2xl bg-[#0B0B10] border border-[#FF304C]/35 flex items-center justify-center overflow-hidden">
              <RobotAssistant state={robotState} gatewayHealthy={gatewayHealthy} compact />
            </div>
            <div>
              <div className="text-xs font-semibold text-[#F8F8FA] flex items-center space-x-1.5">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    SHIELD_PRIORITY_STATES.has(robotState) || robotState === 'LISTENING' || robotState === 'THINKING'
                      ? 'bg-[#FF304C]'
                      : 'bg-emerald-400'
                  }`}
                />
                <span>
                  {robotState === 'PROTECTING'
                    ? 'PROTECTING'
                    : robotState === 'ALERT' || robotState === 'SHIELD_DEPLOYED'
                      ? 'ALERT'
                      : robotState === 'IDLE'
                        ? 'READY'
                        : robotState}
                </span>
              </div>
              <div className="text-[11px] text-[#A7A7B5]">
                {robotState === 'PROTECTING'
                  ? 'Unauthorized action blocked.'
                  : robotState === 'ALERT' || robotState === 'SHIELD_DEPLOYED'
                    ? 'Suspicious instruction detected.'
                    : 'Your Secure AI Co-Pilot'}
              </div>
            </div>
          </div>

          <div className="flex items-center space-x-1.5">
            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label="Open security details"
              className="px-2.5 py-1 rounded-xl text-[11px] bg-white/[0.05] border border-white/10 text-[#F8F8FA]"
            >
              Security
            </button>
            <button
              type="button"
              onClick={() => setMobileRobotExpanded(!mobileRobotExpanded)}
              className="p-1.5 rounded-xl bg-white/[0.05] border border-white/10 text-[#A7A7B5]"
              aria-label="Expand robot panel"
            >
              {mobileRobotExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>

        {mobileRobotExpanded && (
          <div className="pt-2 pb-1 flex justify-center border-t border-white/[0.06] mt-2">
            <RobotAssistant
              state={robotState}
              gatewayHealthy={gatewayHealthy}
              speakingPulse={voice.speakingPulse}
              blockedSummary={blockedSummary}
              alertSummary={alertSummary}
              isListening={voice.isListening}
              isSpeaking={voice.isSpeaking}
              muted={voice.muted}
              autoSpeak={voice.autoSpeak}
              onMicToggle={handleMicToggle}
              onToggleMute={handleToggleMute}
              onToggleAutoSpeak={() => voice.setAutoSpeak(!voice.autoSpeak)}
              onStopSpeaking={voice.stopSpeaking}
              onInspectSecurity={() => setDrawerOpen(true)}
            />
          </div>
        )}
      </div>

      {/* REGION 2 — MAIN CHATBOT GLASS PANEL (~40–45% desktop) */}
      <section className="flex-1 lg:w-[44%] xl:w-[45%] flex flex-col min-w-0 min-h-0 glass-panel rounded-[26px] overflow-hidden panel-enter">
        {/* Top Chat Card Header */}
        <div className="px-5 py-3.5 border-b border-white/[0.07] flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex items-center space-x-3 min-w-0">
            <div className="w-9 h-9 rounded-full bg-[rgba(255,48,76,0.14)] border border-[#FF304C]/55 flex items-center justify-center shrink-0">
              <Bot className="w-4 h-4 text-[#FF304C]" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-[#F8F8FA] truncate">Guard Assistant</div>
              <div className="text-[11px] text-[#A7A7B5] truncate">Your Secure AI Co-Pilot.</div>
            </div>
          </div>

          <div className="flex items-center space-x-2">
            <select
              value={selectedTaskId}
              onChange={(e) => setSelectedTaskId(e.target.value)}
              aria-label="Active task contract"
              className="bg-[rgba(255,255,255,0.05)] border border-white/10 focus:border-[#FF304C]/65 rounded-full px-3 py-1 text-[11px] font-mono text-[#F8F8FA] focus:outline-none truncate max-w-[165px] sm:max-w-[205px]"
            >
              {tasks.map((t) => (
                <option key={t.task_id} value={t.task_id} className="bg-[#0E0E14] text-[#F8F8FA]">
                  {t.task_id} {t.revoked ? '(Revoked)' : ''}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              aria-label="Inspect security details"
              title="Open detailed Security & Evidence drawer"
              className="xl:hidden p-1.5 rounded-full bg-white/[0.05] border border-white/10 text-[#A7A7B5] hover:text-[#F8F8FA] transition"
            >
              <Layers className="w-3.5 h-3.5 text-[#FF304C]" />
            </button>
          </div>
        </div>

        {/* Dynamic Security Event Alert Bar (ONLY when a real backend event exists) */}
        {securityAlertBar && (
          <div
            role="alert"
            aria-live="assertive"
            className="px-4 py-2 bg-[rgba(255,48,76,0.14)] border-b border-[#FF304C]/45 flex items-center justify-between gap-2 text-xs"
          >
            <button
              type="button"
              onClick={handleInspectSecurity}
              className="flex items-center space-x-2 text-left min-w-0 hover:underline"
            >
              {securityAlertBar.kind === 'INJECTION' ? (
                <AlertTriangle className="w-3.5 h-3.5 text-[#FF304C] shrink-0" aria-hidden="true" />
              ) : (
                <ShieldAlert className="w-3.5 h-3.5 text-[#FF304C] shrink-0" aria-hidden="true" />
              )}
              <span className="truncate text-[#F8F8FA]">
                <strong>{securityAlertBar.title}</strong> ·{' '}
                <span className="text-[#A7A7B5]">{securityAlertBar.detail}</span>
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSecurityAlertBar(null)}
              aria-label="Dismiss security alert"
              className="text-[11px] text-[#A7A7B5] hover:text-[#F8F8FA] shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {(errorMsg || voice.micError || voice.speechNotice) && (
          <div
            role="status"
            aria-live="polite"
            className="px-4 py-2 bg-[rgba(255,48,76,0.10)] border-b border-[#FF304C]/35 text-xs text-[#F8F8FA] flex items-center justify-between gap-2"
          >
            <span className="truncate">{errorMsg || voice.micError || voice.speechNotice}</span>
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null);
                voice.setMicError(null);
                voice.setSpeechNotice(null);
              }}
              aria-label="Dismiss notice"
              className="text-[11px] text-[#A7A7B5] hover:text-[#F8F8FA] shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Frosted-Glass Conversation Stream */}
        <div
          role="log"
          aria-live="polite"
          aria-relevant="additions text"
          aria-label="Guard Assistant conversation"
          className="flex-1 overflow-y-auto px-4 sm:px-5 py-5 space-y-5"
        >
          {messages.length === 0 && !sending && (
            <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto space-y-4 py-6">
              <div className="w-12 h-12 rounded-2xl bg-[rgba(255,48,76,0.14)] border border-[#FF304C]/50 flex items-center justify-center shadow-red-glow">
                <ShieldCheck className="w-6 h-6 text-[#FF304C]" />
              </div>
              <div className="space-y-1.5">
                <h2 className="text-base font-semibold text-[#F8F8FA]">
                  Start a secure conversation
                </h2>
                <p className="text-xs text-[#A7A7B5] leading-relaxed">
                  Ask questions, upload documents or images, or request tool actions within your active task permissions.
                </p>
              </div>
              <div className="w-full space-y-2 pt-1">
                {SUGGESTED_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => setInputText(prompt)}
                    className="w-full text-left px-4 py-2.5 rounded-2xl text-xs bg-white/[0.04] hover:bg-white/[0.08] text-[#A7A7B5] hover:text-[#F8F8FA] border border-white/[0.08] hover:border-[#FF304C]/45 transition"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((m) => (
            <ChatMessageRow
              key={m.message_id}
              message={m}
              isSynthesisSupported={voice.isSynthesisSupported}
              isThisSpeaking={voice.isSpeaking && voice.speakingMessageId === m.message_id}
              onSpeakToggle={handleMessageSpeakToggle}
              onInspectTrace={handleInspectTrace}
            />
          ))}

          {pendingTaskApprovals.length > 0 && (
            <div className="p-4 rounded-2xl glass-panel-red space-y-2.5 max-w-[92%]">
              <div className="flex items-center space-x-2 text-xs font-semibold text-[#F8F8FA]">
                <ShieldAlert className="w-4 h-4 text-[#FF304C]" />
                <span>Human Approval Required ({pendingTaskApprovals.length})</span>
              </div>
              {pendingTaskApprovals.map((appr) => (
                <div
                  key={appr.approval_id}
                  className="p-3 rounded-xl bg-black/40 border border-white/10 space-y-2 text-xs"
                >
                  <div className="text-[#F8F8FA]">{appr.risk_summary || `Action ${appr.action_id}`}</div>
                  <div className="text-[11px] font-mono text-[#A7A7B5] truncate">
                    Params: {JSON.stringify(appr.parameters)}
                  </div>
                  <div className="flex items-center space-x-2 pt-1">
                    <button
                      type="button"
                      disabled={resolvingId === appr.approval_id}
                      onClick={() => handleResolveApproval(appr.approval_id, true)}
                      className="px-3 py-1 rounded-lg bg-[#F8F8FA] text-[#050509] font-semibold hover:bg-white transition disabled:opacity-50"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      disabled={resolvingId === appr.approval_id}
                      onClick={() => handleResolveApproval(appr.approval_id, false)}
                      className="px-3 py-1 rounded-lg bg-[#FF304C]/20 text-[#FF304C] border border-[#FF304C]/50 hover:bg-[#FF304C]/30 transition disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {sending && (
            <div role="status" aria-live="polite" className="flex items-center space-x-2.5 text-xs text-[#A7A7B5] pl-9">
              <span className="w-2 h-2 rounded-full bg-[#FF304C] animate-ping" />
              <span>{streamStageLabel}</span>
            </div>
          )}

          <div ref={chatBottomRef} />
        </div>

        {/* Bottom Floating Frosted Glass Composer */}
        <div className="p-3.5 border-t border-white/[0.06] shrink-0">
          {pendingAttachments.length > 0 && (
            <div className="mb-2.5 flex flex-wrap gap-2">
              {pendingAttachments.map((att) => (
                <div
                  key={att.upload_id}
                  className={`inline-flex items-center space-x-2 px-3 py-1.5 rounded-2xl bg-white/[0.05] border text-xs text-[#F8F8FA] ${
                    (att.findings_count || 0) > 0 ? 'border-[#FF304C]/65' : 'border-white/12'
                  }`}
                >
                  <FileText className="w-3.5 h-3.5 text-[#FF304C] shrink-0" />
                  <span className="truncate max-w-[140px]">{att.filename}</span>
                  <span className="text-[10px] text-[#A7A7B5]">{formatBytes(att.size_bytes)}</span>
                  <button
                    type="button"
                    onClick={() =>
                      setPendingAttachments((prev) => prev.filter((x) => x.upload_id !== att.upload_id))
                    }
                    className="text-[#A7A7B5] hover:text-[#FF304C]"
                    aria-label={`Remove ${att.filename}`}
                  >
                    <X className="w-3 h-3" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {voice.isListening && (
            <div className="mb-2 px-3.5 py-1.5 rounded-full bg-[rgba(255,48,76,0.14)] border border-[#FF304C]/50 flex items-center justify-between text-xs">
              <span className="flex items-center space-x-2 truncate text-[#F8F8FA]">
                <span className="w-2 h-2 rounded-full bg-[#FF304C] animate-pulse shrink-0" />
                <span className="truncate">
                  {voice.interimTranscript ? `"${voice.interimTranscript}"` : 'Listening to microphone...'}
                </span>
              </span>
              <button
                type="button"
                onClick={voice.stopListening}
                className="text-[11px] text-[#FF304C] hover:underline ml-2 shrink-0"
              >
                Stop
              </button>
            </div>
          )}

          <form
            onSubmit={handleSendMessage}
            className="flex items-center gap-1.5 sm:gap-2 px-3 py-2 rounded-full bg-[rgba(24,24,34,0.82)] border border-white/12 focus-within:border-[#FF304C]/75 focus-within:shadow-red-glow transition"
          >
            <input
              ref={fileInputRef}
              type="file"
              aria-label="Upload document attachment"
              accept=".txt,.md,.csv,.json,.pdf,.docx"
              onChange={handleFileUpload}
              className="hidden"
            />
            <input
              ref={imageInputRef}
              type="file"
              aria-label="Upload image attachment"
              accept=".png,.jpg,.jpeg"
              onChange={handleFileUpload}
              className="hidden"
            />

            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              title="Attach document (PDF, TXT, DOCX, CSV)"
              aria-label="Attach document"
              className="p-2 rounded-full text-[#A7A7B5] hover:text-[#F8F8FA] hover:bg-white/[0.06] disabled:opacity-40 transition"
            >
              <Paperclip className="w-4 h-4" aria-hidden="true" />
            </button>

            <button
              type="button"
              disabled={uploading}
              onClick={() => imageInputRef.current?.click()}
              title="Upload image (PNG, JPEG)"
              aria-label="Upload image"
              className="p-2 rounded-full text-[#A7A7B5] hover:text-[#F8F8FA] hover:bg-white/[0.06] disabled:opacity-40 transition"
            >
              <ImageIcon className="w-4 h-4" aria-hidden="true" />
            </button>

            <input
              type="text"
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              aria-label="Message Guard Assistant"
              placeholder={
                selectedTask
                  ? 'Ask Guard Assistant anything...'
                  : 'Select an active task to start...'
              }
              disabled={!selectedTaskId || sending}
              className="flex-1 bg-transparent px-1 py-1 text-sm text-[#F8F8FA] placeholder-[#A7A7B5]/70 focus:outline-none min-w-0"
            />

            <button
              type="button"
              onClick={handleMicToggle}
              title={voice.isListening ? 'Stop microphone' : 'Voice input'}
              aria-label={voice.isListening ? 'Stop microphone' : 'Start microphone'}
              className={`p-2 rounded-full transition ${
                voice.isListening
                  ? 'bg-[#FF304C] text-white shadow-red-glow'
                  : 'text-[#A7A7B5] hover:text-[#F8F8FA] hover:bg-white/[0.06]'
              }`}
            >
              {voice.isListening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
            </button>

            {sending ? (
              <button
                type="button"
                onClick={handleCancelRequest}
                title="Cancel request"
                aria-label="Cancel request"
                className="w-9 h-9 rounded-full bg-[#FF304C]/20 text-[#FF304C] border border-[#FF304C]/65 flex items-center justify-center hover:bg-[#FF304C]/35 transition shrink-0"
              >
                <Square className="w-3.5 h-3.5 fill-current" />
              </button>
            ) : (
              <button
                type="submit"
                disabled={!selectedTaskId || !inputText.trim()}
                title="Send message"
                aria-label="Send message"
                className="w-9 h-9 rounded-full bg-gradient-to-br from-[#FF304C] to-[#E11D48] text-white flex items-center justify-center hover:brightness-110 disabled:bg-white/10 disabled:from-transparent disabled:to-transparent disabled:text-[#A7A7B5]/50 transition shrink-0 shadow-[0_0_20px_rgba(255,48,76,0.55)]"
              >
                <Send className="w-4 h-4" />
              </button>
            )}
          </form>
        </div>
      </section>

      {/* REGION 3 — MIDDLE-RIGHT 3 STACKED SECURITY GLASS CARDS (~20-23% xl desktop) */}
      <aside aria-label="Security telemetry panel" className="hidden xl:flex xl:w-[23%] min-w-[260px] flex-col min-h-0 panel-enter">
        <SecurityColumn
          gatewayHealthy={gatewayHealthy}
          sessionFrozen={sessionFrozen}
          robotState={robotState}
          selectedTask={selectedTask}
          restrictions={restrictions}
          recentBackendEvents={recentSecurityEvents}
          recentActivityRecords={recentActivityRecords}
          onViewAllSecurity={onNavigateSecurity}
          onInspectDetails={handleInspectSecurity}
        />
      </aside>

      {/* REGION 4 — FAR-RIGHT CINEMATIC ARMORED ROBOT + STATUS PANEL (~29-31% desktop) */}
      <section aria-label="Armored AI Robot Guard" className="hidden md:flex md:w-[320px] lg:w-[340px] xl:w-[31%] flex-col min-h-0 shrink-0 panel-enter">
        <RobotAssistant
          state={robotState}
          gatewayHealthy={gatewayHealthy}
          speakingPulse={voice.speakingPulse}
          blockedSummary={blockedSummary}
          alertSummary={alertSummary}
          isListening={voice.isListening}
          isSpeaking={voice.isSpeaking}
          muted={voice.muted}
          autoSpeak={voice.autoSpeak}
          onMicToggle={handleMicToggle}
          onToggleMute={handleToggleMute}
          onToggleAutoSpeak={handleToggleAutoSpeak}
          onStopSpeaking={voice.stopSpeaking}
          onInspectSecurity={handleInspectSecurity}
        />
      </section>

      {/* COLLAPSIBLE DRAWER FOR MEDIUM SCREENS & DETAILED SIP EVIDENCE INSPECTION */}
      <SecurityDetailsDrawer
        open={drawerOpen}
        closeButtonRef={drawerCloseBtnRef}
        gatewayHealthy={gatewayHealthy}
        sessionFrozen={sessionFrozen}
        robotState={robotState}
        selectedTask={selectedTask}
        selectedTrace={selectedTrace}
        selectedEvidence={selectedEvidence}
        restrictions={restrictions}
        recentSecurityEvents={recentSecurityEvents}
        recentActivityRecords={recentActivityRecords}
        isSynthesisSupported={voice.isSynthesisSupported}
        availableVoices={voice.availableVoices}
        selectedVoiceURI={voice.selectedVoiceURI}
        onVoiceURIChange={voice.setSelectedVoiceURI}
        onClose={handleCloseDrawer}
        onNavigateEvidence={onNavigateEvidence}
        onNavigateSecurity={onNavigateSecurity}
      />
    </div>
  );
};
