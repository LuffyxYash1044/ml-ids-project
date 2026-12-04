import React, { useState, useEffect } from 'react';
import GlassCard from '../components/GlassCard';
import api from '../services/api';

const SoarCenter = () => {
    const [stats, setStats] = useState({ total_mitigated: 0, active_rules: 0, auto_blocked: 0, manual_blocked: 0 });
    const [policies, setPolicies] = useState([]);
    const [actions, setActions] = useState([]);
    const [loading, setLoading] = useState(true);
    const [deploying, setDeploying] = useState(false);
    const [feedback, setFeedback] = useState(null);

    const [manualForm, setManualForm] = useState({
        protocol_type: 'tcp',
        service: 'http',
        flag: 'S0',
        action_type: 'DROP_FLOW'
    });

    const fetchSoarData = async () => {
        try {
            const res = await api.get('/soar/overview');
            setStats(res.data.stats);
            setPolicies(res.data.policies);
            setActions(res.data.actions);
        } catch (err) {
            console.error('Failed to load SOAR telemetry:', err);
            const status = err.response?.status;
            const targetUrl = err.config?.baseURL ? `${err.config.baseURL}${err.config.url || ''}` : '/api/soar/overview';
            const detail = status === 401 || status === 422
                ? `Authentication error (${status}) — please Sign Out and log in again.`
                : status
                    ? `Backend returned HTTP ${status} from ${targetUrl}.`
                    : `Network error reaching ${targetUrl} (check VITE_API_URL or backend status).`;
            setFeedback({ type: 'error', text: `Unable to sync SOAR telemetry from Flask backend. ${detail}` });
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchSoarData();
    }, []);

    const handleTogglePolicy = async (policy) => {
        const nextState = !policy.is_enabled;
        // Optimistic UI update
        setPolicies((prev) =>
            prev.map((p) => (p.id === policy.id ? { ...p, is_enabled: nextState } : p))
        );

        try {
            await api.patch(`/soar/policies/${policy.id}/toggle`);
            setFeedback({
                type: 'success',
                text: `Playbook "${policy.name}" ${nextState ? 'enabled' : 'paused'}.`
            });
        } catch (err) {
            // Revert on failure
            setPolicies((prev) =>
                prev.map((p) => (p.id === policy.id ? { ...p, is_enabled: policy.is_enabled } : p))
            );
            setFeedback({ type: 'error', text: `Failed to toggle playbook "${policy.name}".` });
        }
    };

    const handleManualDeploy = async (e) => {
        e.preventDefault();
        if (deploying) return;

        setDeploying(true);
        try {
            await api.post('/soar/mitigate', {
                ...manualForm,
                prediction: 'Manual_Containment',
                confidence: 100.0
            });
            setFeedback({
                type: 'success',
                text: `Enforced ${manualForm.action_type} rule for ${manualForm.protocol_type.toUpperCase()}/${manualForm.service} (${manualForm.flag}).`
            });
            await fetchSoarData();
        } catch (err) {
            setFeedback({ type: 'error', text: 'Failed to deploy custom firewall rule.' });
        } finally {
            setDeploying(false);
        }
    };

    const handleRevoke = async (actionId) => {
        try {
            await api.patch(`/soar/actions/${actionId}/revoke`);
            setFeedback({ type: 'success', text: `Firewall rule #${actionId} rolled back.` });
            await fetchSoarData();
        } catch (err) {
            setFeedback({ type: 'error', text: `Failed to revoke rule #${actionId}.` });
        }
    };

    const renderKpiValue = (value, colorClass = 'text-white') => {
        if (loading) {
            return <div className="h-9 w-24 rounded-xl bg-white/15 animate-pulse mt-2" />;
        }
        return (
            <p className={`text-3xl font-bold font-mono tabular-nums tracking-tight mt-2 ${colorClass}`}>
                {Number(value || 0).toLocaleString()}
            </p>
        );
    };

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-hidden font-sans">
            
            {/* Ambient Light Orbs for Glass Refraction */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden">
                <div className="absolute -top-24 right-1/3 w-[480px] h-[480px] rounded-full bg-emerald-400/14 blur-[130px]" />
                <div className="absolute top-1/2 left-12 w-[420px] h-[420px] rounded-full bg-sky-400/15 blur-[130px]" />
                <div className="absolute -bottom-24 right-16 w-[480px] h-[480px] rounded-full bg-indigo-500/15 blur-[140px]" />
            </div>

            <div className="relative z-10 max-w-7xl mx-auto space-y-7">
                
                {/* Top Frosted Header */}
                <GlassCard className="p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                    <div>
                        <div className="flex items-center gap-2.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-[#10B981] shadow-[0_0_12px_#10B981] animate-pulse" />
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                SOAR Incident Response & Containment
                            </h1>
                        </div>
                        <p className="text-sm text-slate-300/90 mt-1">
                            Autonomous threat containment playbooks, synthesized iptables enforcement, and rollback ledger
                        </p>
                    </div>

                    <span className="px-4 py-1.5 rounded-full bg-emerald-400/15 border border-emerald-300/35 text-[#10B981] text-xs font-mono font-semibold">
                        IPS MODE: ACTIVE ENFORCEMENT
                    </span>
                </GlassCard>

                {/* Inline Operation Feedback Banner */}
                {feedback && (
                    <div
                        className={`px-5 py-3 rounded-2xl backdrop-blur-xl border text-xs font-mono flex items-center justify-between ${
                            feedback.type === 'error'
                                ? 'bg-red-500/15 border-red-400/35 text-red-200'
                                : 'bg-emerald-500/15 border-emerald-400/35 text-emerald-200'
                        }`}
                    >
                        <span>{feedback.text}</span>
                        <button
                            type="button"
                            onClick={() => setFeedback(null)}
                            className="text-white/75 hover:text-white ml-4 cursor-pointer"
                        >
                            ✕
                        </button>
                    </div>
                )}

                {/* 4 Tactile Frosted KPI Metrics */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Total Mitigations</p>
                        {renderKpiValue(stats.total_mitigated, 'text-white')}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Active Firewall Rules</p>
                        {renderKpiValue(stats.active_rules, 'text-[#10B981]')}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Auto-Playbook Blocks</p>
                        {renderKpiValue(stats.auto_blocked, 'text-amber-300')}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Analyst Overrides</p>
                        {renderKpiValue(stats.manual_blocked, 'text-sky-300')}
                    </GlassCard>
                </div>

                {/* Playbooks + Manual Rule Injector */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    
                    {/* Automated Playbooks */}
                    <GlassCard className="lg:col-span-2 p-6 space-y-4">
                        <div className="flex items-center justify-between">
                            <h2 className="text-base font-semibold tracking-tight text-white">
                                Automated Containment Playbooks
                            </h2>
                            <span className="text-xs font-mono text-slate-300/85">Real-time & batch triggers</span>
                        </div>

                        {loading ? (
                            <div className="space-y-3">
                                {[1, 2, 3].map((n) => (
                                    <div key={n} className="h-20 rounded-2xl bg-white/[0.06] animate-pulse" />
                                ))}
                            </div>
                        ) : policies.length === 0 ? (
                            <div className="p-8 rounded-2xl border border-dashed border-white/15 text-center text-sm text-slate-300">
                                No SOAR policies configured in SQLite yet.
                            </div>
                        ) : (
                            <div className="space-y-3">
                                {policies.map((policy) => (
                                    <div
                                        key={policy.id}
                                        className="flex items-center justify-between gap-4 p-4 rounded-2xl bg-white/[0.06] border border-white/20 hover:border-white/35 transition-all"
                                    >
                                        <div>
                                            <div className="flex flex-wrap items-center gap-2.5">
                                                <span className="font-semibold text-sm text-white">{policy.name}</span>
                                                <span className="text-[11px] font-mono tabular-nums px-2.5 py-0.5 rounded-full bg-white/10 border border-white/20 text-sky-200">
                                                    ≥ {policy.min_confidence}% CONF
                                                </span>
                                            </div>
                                            <p className="text-xs font-mono text-slate-300 mt-1.5">
                                                Trigger: {policy.target_category} → Action:{' '}
                                                <span className="text-[#10B981] font-semibold">{policy.action_type}</span>
                                            </p>
                                        </div>

                                        <button
                                            type="button"
                                            role="switch"
                                            aria-checked={Boolean(policy.is_enabled)}
                                            aria-label={`Toggle ${policy.name}`}
                                            onClick={() => handleTogglePolicy(policy)}
                                            className={`shrink-0 w-12 h-6 rounded-full transition-colors p-1 cursor-pointer border focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300 ${
                                                policy.is_enabled
                                                    ? 'bg-[#10B981] border-emerald-300/60'
                                                    : 'bg-white/15 border-white/25'
                                            }`}
                                        >
                                            <div
                                                className={`w-4 h-4 rounded-full bg-white shadow transition-transform ${
                                                    policy.is_enabled ? 'translate-x-6' : 'translate-x-0'
                                                }`}
                                            />
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                    </GlassCard>

                    {/* Manual Rule Dispatcher */}
                    <GlassCard className="p-6">
                        <form onSubmit={handleManualDeploy} className="space-y-4">
                            <div>
                                <h2 className="text-base font-semibold tracking-tight text-white">
                                    Deploy Custom Containment
                                </h2>
                                <p className="text-xs text-slate-300/85 mt-0.5">
                                    Synthesize and enforce an immediate firewall rule
                                </p>
                            </div>

                            <div className="grid grid-cols-2 gap-3">
                                <div>
                                    <label className="block text-xs font-mono text-slate-300 mb-1.5">Protocol</label>
                                    <select
                                        value={manualForm.protocol_type}
                                        onChange={(e) => setManualForm({ ...manualForm, protocol_type: e.target.value })}
                                        className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3 py-2 text-xs font-mono text-white focus:border-white/60 focus:outline-none"
                                    >
                                        <option value="tcp">TCP</option>
                                        <option value="udp">UDP</option>
                                        <option value="icmp">ICMP</option>
                                    </select>
                                </div>
                                <div>
                                    <label className="block text-xs font-mono text-slate-300 mb-1.5">Service</label>
                                    <select
                                        value={manualForm.service}
                                        onChange={(e) => setManualForm({ ...manualForm, service: e.target.value })}
                                        className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3 py-2 text-xs font-mono text-white focus:border-white/60 focus:outline-none"
                                    >
                                        <option value="http">http (80)</option>
                                        <option value="https">https (443)</option>
                                        <option value="ssh">ssh (22)</option>
                                        <option value="ftp">ftp (21)</option>
                                        <option value="telnet">telnet (23)</option>
                                        <option value="smtp">smtp (25)</option>
                                    </select>
                                </div>
                            </div>

                            <div className="grid grid-cols-2 gap-3">
                                <div>
                                    <label className="block text-xs font-mono text-slate-300 mb-1.5">TCP Flag</label>
                                    <select
                                        value={manualForm.flag}
                                        onChange={(e) => setManualForm({ ...manualForm, flag: e.target.value })}
                                        className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3 py-2 text-xs font-mono text-white focus:border-white/60 focus:outline-none"
                                    >
                                        <option value="S0">S0 (SYN Flood)</option>
                                        <option value="REJ">REJ (Rejected)</option>
                                        <option value="SF">SF (Normal)</option>
                                    </select>
                                </div>
                                <div>
                                    <label className="block text-xs font-mono text-slate-300 mb-1.5">Action</label>
                                    <select
                                        value={manualForm.action_type}
                                        onChange={(e) => setManualForm({ ...manualForm, action_type: e.target.value })}
                                        className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3 py-2 text-xs font-mono text-white focus:border-white/60 focus:outline-none"
                                    >
                                        <option value="DROP_FLOW">Drop Flow</option>
                                        <option value="SYN_RATE_LIMIT">SYN Rate-Limit</option>
                                        <option value="QUARANTINE_PORT">Quarantine Port</option>
                                    </select>
                                </div>
                            </div>

                            <button
                                type="submit"
                                disabled={deploying}
                                className="w-full py-3 rounded-full bg-[#EF4444] hover:bg-red-500 active:scale-[0.98] disabled:opacity-50 text-white font-bold text-xs tracking-wide shadow-[0_0_20px_rgba(239,68,68,0.35)] transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-300"
                            >
                                {deploying ? 'Synthesizing Rule...' : 'Enforce Firewall Rule'}
                            </button>
                        </form>
                    </GlassCard>
                </div>

                {/* Frosted Active Containment Ledger (hoverGlow omitted to prevent row glare) */}
                <GlassCard className="overflow-hidden">
                    <div className="px-6 py-4 border-b border-white/15 bg-white/[0.03] flex items-center justify-between">
                        <h2 className="text-base font-semibold tracking-tight text-white">
                            Firewall Enforcement & Audit Ledger
                        </h2>
                        <span className="text-xs font-mono tabular-nums text-slate-300">
                            Showing latest {actions.length} actions
                        </span>
                    </div>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse">
                            <thead>
                                <tr className="bg-white/[0.04] border-b border-white/15 text-[11px] font-mono uppercase tracking-wider text-slate-300">
                                    <th className="py-3.5 px-5">Timestamp</th>
                                    <th className="py-3.5 px-5">Trigger</th>
                                    <th className="py-3.5 px-5">Signature</th>
                                    <th className="py-3.5 px-5">Synthesized iptables Rule</th>
                                    <th className="py-3.5 px-5">Status</th>
                                    <th className="py-3.5 px-5 text-right">Control</th>
                                </tr>
                            </thead>

                            <tbody className="divide-y divide-white/10 text-sm font-mono tabular-nums">
                                {actions.length === 0 ? (
                                    <tr>
                                        <td colSpan="6" className="py-10 text-center text-slate-300/80 font-sans text-sm">
                                            No containment actions executed yet. Upload a CSV scan or deploy a manual rule above.
                                        </td>
                                    </tr>
                                ) : (
                                    actions.map((act) => (
                                        <tr key={act.id} className="hover:bg-white/[0.06] transition-colors">
                                            <td className="py-3.5 px-5 text-xs text-slate-300 whitespace-nowrap">
                                                {act.created_at}
                                            </td>

                                            <td className="py-3.5 px-5 whitespace-nowrap">
                                                <span
                                                    className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                                                        act.trigger_mode === 'AUTO_PLAYBOOK'
                                                            ? 'bg-amber-400/20 text-amber-300 border border-amber-300/35'
                                                            : 'bg-sky-400/20 text-sky-300 border border-sky-300/35'
                                                    }`}
                                                >
                                                    {act.trigger_mode === 'AUTO_PLAYBOOK' ? 'AUTO' : 'MANUAL'}
                                                </span>
                                            </td>

                                            <td className="py-3.5 px-5 text-xs text-white whitespace-nowrap">
                                                {act.protocol_type.toUpperCase()}/{act.service} ({act.flag}) • {act.confidence}%
                                            </td>

                                            <td
                                                className="py-3.5 px-5 text-xs text-[#10B981] max-w-md truncate"
                                                title={act.firewall_rule}
                                            >
                                                {act.firewall_rule}
                                            </td>

                                            <td className="py-3.5 px-5 whitespace-nowrap">
                                                <span
                                                    className={`text-xs font-semibold ${
                                                        act.status === 'ACTIVE'
                                                            ? 'text-[#10B981]'
                                                            : 'text-slate-400 line-through'
                                                    }`}
                                                >
                                                    {act.status}
                                                </span>
                                            </td>

                                            <td className="py-3.5 px-5 text-right whitespace-nowrap">
                                                {act.status === 'ACTIVE' ? (
                                                    <button
                                                        type="button"
                                                        onClick={() => handleRevoke(act.id)}
                                                        className="px-3.5 py-1 rounded-full bg-white/10 hover:bg-red-500/25 active:scale-95 hover:text-[#EF4444] border border-white/25 text-slate-100 text-xs transition-all cursor-pointer"
                                                    >
                                                        Revoke
                                                    </button>
                                                ) : (
                                                    <span className="text-xs text-slate-400">Rolled back</span>
                                                )}
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </GlassCard>

            </div>
        </div>
    );
};

export default SoarCenter;
