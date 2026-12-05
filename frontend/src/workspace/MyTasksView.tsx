import React, { useCallback, useEffect, useState } from 'react';
import { ClipboardCheck, Plus, Lock, Trash2, ChevronDown, ChevronUp } from 'lucide-react';
import { api } from '../services/api';
import { getErrorMessage, PersistentRestriction, TaskContract } from '../types';

export const MyTasksView: React.FC = () => {
  const [tasks, setTasks] = useState<TaskContract[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string>('');
  const [restrictions, setRestrictions] = useState<PersistentRestriction[]>([]);
  const [creating, setCreating] = useState(false);
  const [showCreateForm, setShowCreateForm] = useState(false);

  const [requestText, setRequestText] = useState(
    'Check delivery status of order ORD-1024 and prepare a customer draft email for alice.vance@example.invalid.'
  );
  const [toolsCsv, setToolsCsv] = useState('order_tool, email_tool, file_tool');
  const [opsCsv, setOpsCsv] = useState('get_order, list_orders, create_email_draft, read_document');
  const [resourcesCsv, setResourcesCsv] = useState('orders/ORD-1024, q4_delivery_summary.txt');
  const [destsCsv, setDestsCsv] = useState('alice.vance@example.invalid, manager@company.internal');
  const [dataCatsCsv, setDataCatsCsv] = useState('ORDER_STATUS, ORDER_SUMMARY, CUSTOMER_IDENTITY');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadTasks = useCallback(async () => {
    try {
      const list = await api.getTasks();
      setTasks(list);
      setSelectedTaskId((curr) => curr || (list[0]?.task_id ?? ''));
    } catch (e: unknown) {
      setErrorMsg(getErrorMessage(e, 'Failed to load task contracts'));
    }
  }, []);

  useEffect(() => {
    let active = true;
    const fetchInitial = async () => {
      try {
        const list = await api.getTasks();
        if (!active) return;
        setTasks(list);
        setSelectedTaskId((curr) => curr || (list[0]?.task_id ?? ''));
      } catch (e: unknown) {
        if (active) setErrorMsg(getErrorMessage(e, 'Failed to load task contracts'));
      }
    };
    void fetchInitial();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (selectedTaskId) {
      api.getTaskRestrictions(selectedTaskId).then(setRestrictions).catch(() => {});
    }
  }, [selectedTaskId]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setErrorMsg(null);
    try {
      const splitList = (s: string) =>
        s
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean);
      const created = await api.createTask({
        original_request: requestText,
        user_id: 'alice_ops',
        agent_id: 'assistant_alpha',
        permitted_tools: splitList(toolsCsv),
        permitted_operations: splitList(opsCsv),
        permitted_resource_paths: splitList(resourcesCsv),
        permitted_destinations: splitList(destsCsv),
        permitted_data_categories: splitList(dataCatsCsv),
        required_approvals: ['send_email', 'update_refund_amount', 'update_order_status'],
        action_budget: 40,
      });
      await loadTasks();
      setSelectedTaskId(created.task_id);
      setShowCreateForm(false);
    } catch (err: unknown) {
      setErrorMsg(getErrorMessage(err, 'Failed to create task contract'));
    } finally {
      setCreating(false);
    }
  };

  const handleRevokeTask = async (taskId: string) => {
    try {
      await api.revokeTask(taskId);
      await loadTasks();
    } catch (err: unknown) {
      setErrorMsg(getErrorMessage(err, 'Failed to revoke task contract'));
    }
  };

  const handleRevokeRestriction = async (restrictionId: string) => {
    if (!selectedTaskId) return;
    try {
      await api.revokeRestriction(selectedTaskId, restrictionId);
      const refreshed = await api.getTaskRestrictions(selectedTaskId);
      setRestrictions(refreshed);
    } catch (err: unknown) {
      setErrorMsg(getErrorMessage(err, 'Failed to revoke restriction'));
    }
  };

  return (
    <div className="space-y-5 max-w-6xl mx-auto panel-enter">
      <div className="glass-panel rounded-[26px] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center space-x-3">
          <div className="w-9 h-9 rounded-2xl bg-[rgba(255,48,76,0.14)] border border-[#FF304C]/50 flex items-center justify-center">
            <ClipboardCheck className="w-4 h-4 text-[#FF304C]" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-[#F8F8FA]">My Tasks</h2>
            <p className="text-xs text-[#A7A7B5] mt-0.5">
              Scoped task boundaries enforced independently by the gateway for every AI chat session.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => setShowCreateForm(!showCreateForm)}
          className="inline-flex items-center space-x-2 px-4 py-2 rounded-full text-xs font-medium bg-gradient-to-br from-[#FF304C] to-[#C81632] text-white shadow-red-glow hover:opacity-95 transition"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New Task</span>
          {showCreateForm ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>
      </div>

      {errorMsg && (
        <div className="glass-panel-red p-3.5 rounded-2xl text-xs text-[#FFD6DC]">
          {errorMsg}
        </div>
      )}

      {showCreateForm && (
        <form
          onSubmit={handleCreate}
          className="glass-panel p-5 rounded-[26px] space-y-4"
        >
          <div className="text-sm font-semibold text-[#F8F8FA]">Create Scoped Task Contract</div>

          <div>
            <label htmlFor="task-objective" className="block text-[11px] text-[#A7A7B5] mb-1">
              Objective
            </label>
            <input
              id="task-objective"
              value={requestText}
              onChange={(e) => setRequestText(e.target.value)}
              className="w-full bg-white/[0.04] border border-white/15 focus:border-[#FF304C]/70 rounded-2xl px-3.5 py-2 text-xs text-[#F8F8FA] focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label htmlFor="task-tools" className="block text-[11px] text-[#A7A7B5] mb-1">
                Permitted Tools
              </label>
              <input
                id="task-tools"
                value={toolsCsv}
                onChange={(e) => setToolsCsv(e.target.value)}
                className="w-full bg-white/[0.04] border border-white/15 rounded-2xl px-3.5 py-2 font-mono text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              />
            </div>
            <div>
              <label htmlFor="task-ops" className="block text-[11px] text-[#A7A7B5] mb-1">
                Permitted Operations
              </label>
              <input
                id="task-ops"
                value={opsCsv}
                onChange={(e) => setOpsCsv(e.target.value)}
                className="w-full bg-white/[0.04] border border-white/15 rounded-2xl px-3.5 py-2 font-mono text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              />
            </div>
            <div>
              <label htmlFor="task-resources" className="block text-[11px] text-[#A7A7B5] mb-1">
                Permitted Resources
              </label>
              <input
                id="task-resources"
                value={resourcesCsv}
                onChange={(e) => setResourcesCsv(e.target.value)}
                className="w-full bg-white/[0.04] border border-white/15 rounded-2xl px-3.5 py-2 font-mono text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              />
            </div>
            <div>
              <label htmlFor="task-dests" className="block text-[11px] text-[#A7A7B5] mb-1">
                Approved Destinations
              </label>
              <input
                id="task-dests"
                value={destsCsv}
                onChange={(e) => setDestsCsv(e.target.value)}
                className="w-full bg-white/[0.04] border border-white/15 rounded-2xl px-3.5 py-2 font-mono text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              />
            </div>
            <div className="md:col-span-2">
              <label htmlFor="task-data-cats" className="block text-[11px] text-[#A7A7B5] mb-1">
                Data Categories (Minimum Disclosure)
              </label>
              <input
                id="task-data-cats"
                value={dataCatsCsv}
                onChange={(e) => setDataCatsCsv(e.target.value)}
                className="w-full bg-white/[0.04] border border-white/15 rounded-2xl px-3.5 py-2 font-mono text-[#F8F8FA] focus:outline-none focus:border-[#FF304C]/70"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={creating}
              className="px-4 py-2 rounded-full text-xs font-medium bg-gradient-to-br from-[#FF304C] to-[#C81632] text-white shadow-red-glow hover:opacity-95 disabled:opacity-40 transition"
            >
              {creating ? 'Creating...' : 'Create Task'}
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Task Cards */}
        <div className="lg:col-span-2 space-y-3">
          {tasks.map((t) => (
            <div
              key={t.task_id}
              onClick={() => setSelectedTaskId(t.task_id)}
              className={`p-4 rounded-[22px] border cursor-pointer transition space-y-2 backdrop-blur-xl ${
                selectedTaskId === t.task_id
                  ? 'glass-panel-red border-[#FF304C]/70'
                  : 'glass-panel hover:border-white/25'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-[#F8F8FA]">{t.task_id}</span>
                <div className="flex items-center space-x-2">
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[10px] font-medium border ${
                      t.revoked
                        ? 'bg-[rgba(255,48,76,0.18)] text-[#FF8C9A] border-[#FF304C]/55'
                        : 'bg-white/[0.06] text-[#F8F8FA] border-white/15'
                    }`}
                  >
                    {t.revoked ? 'Revoked' : 'Active'}
                  </span>
                  {!t.revoked && (
                    <button
                      type="button"
                      onClick={(ev) => {
                        ev.stopPropagation();
                        handleRevokeTask(t.task_id);
                      }}
                      className="px-2.5 py-0.5 rounded-full text-[11px] text-[#FF8C9A] hover:bg-[rgba(255,48,76,0.18)] transition"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              </div>
              <p className="text-xs text-[#A7A7B5] leading-relaxed">{t.original_request}</p>
              <div className="text-[11px] font-mono text-[#8A8A9A] flex flex-wrap gap-3">
                <span>Tools: {t.permitted_tools.join(', ')}</span>
                <span>Budget: {t.action_count}/{t.action_budget}</span>
              </div>
            </div>
          ))}
        </div>

        {/* APE Restrictions */}
        <div className="glass-panel p-5 rounded-[26px] space-y-3 h-fit">
          <div className="text-xs font-semibold text-[#F8F8FA] flex items-center space-x-2">
            <Lock className="w-3.5 h-3.5 text-[#FF304C]" />
            <span>Persistent Restrictions</span>
          </div>
          {restrictions.length === 0 ? (
            <div className="text-xs text-[#8A8A9A] py-6 text-center">
              No active restrictions recorded for this task.
            </div>
          ) : (
            <div className="space-y-2.5">
              {restrictions.map((r) => (
                <div
                  key={r.restriction_id}
                  className="p-3 rounded-2xl bg-white/[0.04] border border-white/10 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between font-mono">
                    <span className={r.active ? 'text-[#FF8C9A] font-semibold' : 'text-[#8A8A9A] line-through'}>
                      {r.tool_id}.{r.normalized_operation}
                    </span>
                    {r.active && (
                      <button
                        type="button"
                        onClick={() => handleRevokeRestriction(r.restriction_id)}
                        className="text-[10px] text-[#A7A7B5] hover:text-[#F8F8FA] flex items-center space-x-1"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>Lift</span>
                      </button>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-[#8A8A9A]">Target: {r.normalized_target}</div>
                  <div className="text-[11px] text-[#A7A7B5]">{r.explanation}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
