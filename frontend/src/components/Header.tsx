import React, { memo, useEffect, useState } from 'react';
import {
  Shield,
  Menu,
  User,
  Volume2,
  VolumeX,
  Bell,
  HelpCircle,
  X,
} from 'lucide-react';

interface HeaderProps {
  gatewayHealthy: boolean;
  sessionFrozen: boolean;
  voiceMuted: boolean;
  notificationsCount: number;
  onToggleVoiceMute: () => void;
  onOpenNotifications: () => void;
  onOpenMobileNav: () => void;
  onNavigateSettings: () => void;
}

export const Header: React.FC<HeaderProps> = memo(({
  gatewayHealthy,
  sessionFrozen,
  voiceMuted,
  notificationsCount,
  onToggleVoiceMute,
  onOpenNotifications,
  onOpenMobileNav,
  onNavigateSettings,
}) => {
  const [helpOpen, setHelpOpen] = useState(false);

  useEffect(() => {
    if (!helpOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setHelpOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [helpOpen]);

  return (
    <header className="relative h-16 px-4 md:px-6 flex items-center justify-between shrink-0 z-30">
      {/* Left: Glowing Shield Logo + LIVE SECURITY GUARD + Exact Subtitle */}
      <div className="flex items-center space-x-3.5 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="md:hidden p-2 rounded-xl text-[#A7A7B5] hover:text-[#F8F8FA] hover:bg-white/5 transition"
        >
          <Menu className="w-5 h-5" aria-hidden="true" />
        </button>

        <div className="w-10 h-10 rounded-2xl bg-gradient-to-br from-[#3A0C16] to-[#13090E] border border-[#FF304C]/65 flex items-center justify-center shadow-[0_0_24px_-4px_rgba(255,48,76,0.55)] shrink-0">
          <Shield className="w-5 h-5 text-[#FF304C]" aria-hidden="true" />
        </div>

        <div className="min-w-0">
          <h1 className="text-sm sm:text-base font-bold tracking-wider text-[#F8F8FA] truncate leading-tight">
            LIVE SECURITY GUARD
          </h1>
          <div className="text-[11px] sm:text-xs text-[#A7A7B5] truncate leading-tight">
            AI Assistant with Independent Tool Security.
          </div>
        </div>
      </div>

      {/* Right: System Online (Genuine Health) + Voice Control + Notifications + Help + User */}
      {/* Note: NO model name / gemma4 badge or selector here per design specification */}
      <div className="flex items-center space-x-2 sm:space-x-2.5 shrink-0">
        {sessionFrozen ? (
          <div
            role="status"
            aria-live="polite"
            className="flex items-center space-x-2 px-3 py-1.5 rounded-full text-xs font-medium bg-[rgba(48,12,18,0.78)] text-[#FF8C9A] border border-[#FF304C]/60 backdrop-blur-md"
            title="Session frozen: all tool execution halted"
          >
            <span className="w-2 h-2 rounded-full bg-[#FF304C] shadow-[0_0_8px_#FF304C]" aria-hidden="true" />
            <span>Session Frozen</span>
          </div>
        ) : gatewayHealthy ? (
          <div
            role="status"
            aria-live="polite"
            className="flex items-center space-x-2 px-3 py-1.5 rounded-full text-xs font-medium bg-[rgba(20,20,28,0.75)] text-[#F8F8FA] border border-white/10 backdrop-blur-md"
            title="Backend Security Gateway health check succeeded"
          >
            <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]" aria-hidden="true" />
            <span className="hidden xs:inline sm:inline">System Online</span>
          </div>
        ) : (
          <div
            role="status"
            aria-live="assertive"
            className="flex items-center space-x-2 px-3 py-1.5 rounded-full text-xs font-medium bg-[rgba(48,12,18,0.78)] text-[#FF8C9A] border border-[#FF304C]/60 backdrop-blur-md"
            title="Backend Security Gateway unreachable"
          >
            <span className="w-2 h-2 rounded-full bg-[#FF304C]" aria-hidden="true" />
            <span>System Offline</span>
          </div>
        )}

        <button
          type="button"
          onClick={onToggleVoiceMute}
          aria-pressed={voiceMuted}
          aria-label={voiceMuted ? 'Unmute assistant voice' : 'Mute assistant voice'}
          title={voiceMuted ? 'Unmute assistant voice' : 'Mute assistant voice'}
          className={`w-9 h-9 rounded-full border backdrop-blur-md flex items-center justify-center transition ${
            voiceMuted
              ? 'bg-[rgba(45,12,18,0.75)] border-[#FF304C]/55 text-[#FF304C]'
              : 'bg-[rgba(20,20,28,0.75)] border-white/10 text-[#A7A7B5] hover:text-[#F8F8FA] hover:border-[#FF304C]/45'
          }`}
        >
          {voiceMuted ? <VolumeX className="w-4 h-4" aria-hidden="true" /> : <Volume2 className="w-4 h-4" aria-hidden="true" />}
        </button>

        <button
          type="button"
          onClick={onOpenNotifications}
          aria-label={`Security notifications${notificationsCount > 0 ? `, ${notificationsCount} pending` : ''}`}
          title="View Security Activity & Notifications"
          className="relative w-9 h-9 rounded-full bg-[rgba(20,20,28,0.75)] border border-white/10 hover:border-[#FF304C]/45 backdrop-blur-md flex items-center justify-center text-[#A7A7B5] hover:text-[#F8F8FA] transition"
        >
          <Bell className="w-4 h-4" aria-hidden="true" />
          {notificationsCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-[#B91C36] text-[10px] font-bold text-white flex items-center justify-center shadow-[0_0_10px_rgba(255,48,76,0.75)]">
              {notificationsCount > 9 ? '9+' : notificationsCount}
            </span>
          )}
        </button>

        <div className="relative">
          <button
            type="button"
            onClick={() => setHelpOpen((prev) => !prev)}
            aria-expanded={helpOpen}
            aria-haspopup="dialog"
            aria-label="Help and architecture guide"
            title="How LIVE SECURITY GUARD protects your tools"
            className="w-9 h-9 rounded-full bg-[rgba(20,20,28,0.75)] border border-white/10 hover:border-[#FF304C]/45 backdrop-blur-md flex items-center justify-center text-[#A7A7B5] hover:text-[#F8F8FA] transition"
          >
            <HelpCircle className="w-4 h-4" aria-hidden="true" />
          </button>

          {helpOpen && (
            <div
              role="dialog"
              aria-label="Security Guard Overview"
              className="absolute right-0 mt-2 w-72 p-4 rounded-2xl glass-panel border border-white/15 z-50 text-xs space-y-2 panel-enter"
            >
              <div className="flex items-center justify-between text-[#F8F8FA] font-semibold">
                <span>Security Guard Overview</span>
                <button
                  type="button"
                  onClick={() => setHelpOpen(false)}
                  aria-label="Close security guide"
                  className="p-1 text-[#A7A7B5] hover:text-[#F8F8FA]"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
              <p className="text-[#A7A7B5] leading-relaxed">
                Every AI tool call is evaluated independently by the backend Security Gateway under your active Task Contract before execution.
              </p>
              <ul className="space-y-1 text-[#A7A7B5] list-disc pl-4">
                <li>Upload files/images safely as untrusted context</li>
                <li>Use Mic for speech-to-text & Speak/Mute for voice replies</li>
                <li>Inspect cryptographic SIP proofs in Evidence</li>
              </ul>
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={onNavigateSettings}
          aria-label="User profile and settings"
          title="Operator profile & settings"
          className="w-9 h-9 rounded-full bg-[rgba(20,20,28,0.75)] border border-white/10 hover:border-[#FF304C]/55 backdrop-blur-md flex items-center justify-center text-[#F8F8FA] transition"
        >
          <User className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
    </header>
  );
});
