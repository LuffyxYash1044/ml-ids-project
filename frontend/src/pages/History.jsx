import React, { useState, useEffect, useMemo } from 'react';
import { Link } from 'react-router-dom';
import GlassCard from '../components/GlassCard';
import api from '../services/api';

const History = () => {
    const [runs, setRuns] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [searchQuery, setSearchQuery] = useState('');
    const [threatFilter, setThreatFilter] = useState('ALL'); // 'ALL' | 'THREATS_ONLY' | 'CLEAN_ONLY'

    const fetchHistory = async () => {
        setLoading(true);
        setError(null);
        try {
            let res;
            try {
                res = await api.get('/history');
            } catch (err) {
                // Fallback to /runs if /history endpoint fails
                res = await api.get('/runs');
            }

            const data = Array.isArray(res.data)
                ? res.data
                : (res.data?.runs || res.data?.history || []);
            setRuns(data);
        } catch (err) {
            console.error('Failed to fetch scan history:', err);
            setError(
                err.response?.data?.error ||
                err.response?.data?.msg ||
                'Unable to retrieve forensic scan ledger from the backend.'
            );
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchHistory();
    }, []);

    const safeRuns = Array.isArray(runs) ? runs : [];

    const filteredRuns = useMemo(() => {
        return safeRuns.filter((run) => {
            const attacks = Number(run.attack_count || 0);
            if (threatFilter === 'THREATS_ONLY' && attacks === 0) return false;
            if (threatFilter === 'CLEAN_ONLY' && attacks > 0) return false;

            if (searchQuery.trim()) {
                const name = String(run.filename || '').toLowerCase();
                if (!name.includes(searchQuery.toLowerCase())) return false;
            }
            return true;
        });
    }, [safeRuns, searchQuery, threatFilter]);

    const totalRuns = safeRuns.length;
    const runsWithThreats = safeRuns.filter((r) => Number(r.attack_count || 0) > 0).length;
    const cleanRuns = Math.max(0, totalRuns - runsWithThreats);

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-hidden font-sans">
            
            {/* Ambient Light Orbs for Glass Refraction */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden">
                <div className="absolute -top-24 left-1/3 w-[460px] h-[460px] rounded-full bg-sky-400/15 blur-[130px]" />
                <div className="absolute top-1/2 right-10 w-[400px] h-[400px] rounded-full bg-emerald-400/12 blur-[130px]" />
                <div className="absolute -bottom-24 left-16 w-[480px] h-[480px] rounded-full bg-indigo-500/15 blur-[140px]" />
            </div>

            <div className="relative z-10 max-w-7xl mx-auto space-y-7">
                
                {/* Frosted Command Header */}
                <GlassCard className="p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                    <div>
                        <div className="flex items-center gap-2.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-sky-300 shadow-[0_0_10px_#7dd3fc]" />
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                Analysis History & Forensic Ledger
                            </h1>
                        </div>
                        <p className="text-sm text-sky-100/75 mt-1">
                            Complete SQLite audit archive of batch NSL-KDD scans and intrusion ratios
                        </p>
                    </div>

                    <div className="flex items-center gap-3">
                        <Link
                            to="/dashboard"
                            className="px-4 py-2.5 rounded-full bg-white/12 hover:bg-white/22 border border-white/25 text-xs font-mono text-white transition-all"
                        >
                            Command Overview
                        </Link>
                        <Link
                            to="/workspace"
                            className="px-5 py-2.5 rounded-full bg-[#10B981]/85 hover:bg-[#10B981] text-slate-950 text-xs font-bold tracking-wide transition-all shadow-[0_0_20px_rgba(16,185,129,0.35)]"
                        >
                            + Back to Workspace
                        </Link>
                    </div>
                </GlassCard>

                {/* Optional Error Notice */}
                {error && (
                    <GlassCard className="p-4 border-red-500/40 bg-red-950/20 flex items-center justify-between gap-4">
                        <p className="text-xs font-mono text-red-200">
                            ⚠️ {error}
                        </p>
                        <button
                            onClick={fetchHistory}
                            className="px-3 py-1 rounded-full bg-red-500/20 hover:bg-red-500 text-red-200 hover:text-white border border-red-400/40 text-xs font-mono transition-all cursor-pointer"
                        >
                            Retry
                        </button>
                    </GlassCard>
                )}

                {/* 3 Frosted Archive Summary Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
                    <GlassCard hoverGlow className="p-5">
                        <p className="text-xs font-mono uppercase text-sky-100/70">Total Archived Scans</p>
                        <p className="text-3xl font-bold text-white font-mono mt-2">
                            {loading ? '—' : totalRuns}
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow className="p-5">
                        <p className="text-xs font-mono uppercase text-sky-100/70">Scans With Intrusions</p>
                        <p className="text-3xl font-bold text-[#EF4444] font-mono mt-2">
                            {loading ? '—' : runsWithThreats}
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow className="p-5">
                        <p className="text-xs font-mono uppercase text-sky-100/70">Clean Baseline Scans</p>
                        <p className="text-3xl font-bold text-[#10B981] font-mono mt-2">
                            {loading ? '—' : cleanRuns}
                        </p>
                    </GlassCard>
                </div>

                {/* Frosted History Table Card */}
                <GlassCard className="overflow-hidden">
                    
                    {/* Filter & Search Toolbar */}
                    <div className="p-5 border-b border-white/15 bg-white/[0.03] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                        <div className="flex items-center gap-2.5">
                            <h2 className="text-base font-semibold text-white">Recorded Batch Runs</h2>
                            <span className="px-3 py-0.5 rounded-full bg-white/10 border border-white/20 text-xs font-mono text-sky-200">
                                {filteredRuns.length} entries
                            </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-3">
                            <input
                                type="text"
                                value={searchQuery}
                                onChange={(e) => setSearchQuery(e.target.value)}
                                placeholder="Search CSV filename..."
                                className="bg-white/10 text-white placeholder-sky-100/55 text-xs font-mono px-4 py-2 rounded-full border border-white/25 focus:border-white/60 focus:outline-none"
                            />

                            <select
                                value={threatFilter}
                                onChange={(e) => setThreatFilter(e.target.value)}
                                className="bg-slate-900/75 text-white text-xs font-mono px-4 py-2 rounded-full border border-white/25 focus:border-white/60 focus:outline-none cursor-pointer"
                            >
                                <option value="ALL">Show: All Scans</option>
                                <option value="THREATS_ONLY">Show: Threats Detected</option>
                                <option value="CLEAN_ONLY">Show: Zero Attacks</option>
                            </select>
                        </div>
                    </div>

                    {/* Data Table */}
                    <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse">
                            <thead>
                                <tr className="bg-white/[0.04] border-b border-white/15 text-[11px] font-mono uppercase tracking-wider text-sky-100/70">
                                    <th className="py-3.5 px-6">Run ID</th>
                                    <th className="py-3.5 px-6">Timestamp</th>
                                    <th className="py-3.5 px-6">Dataset Filename</th>
                                    <th className="py-3.5 px-6">Total Rows</th>
                                    <th className="py-3.5 px-6">Normal</th>
                                    <th className="py-3.5 px-6">Attacks Detected</th>
                                    <th className="py-3.5 px-6 text-right">Threat Density</th>
                                </tr>
                            </thead>

                            <tbody className="divide-y divide-white/10 text-sm font-mono">
                                {loading ? (
                                    <tr>
                                        <td colSpan="7" className="py-10 text-center text-sky-100/65">
                                            Loading forensic archive from SQLite...
                                        </td>
                                    </tr>
                                ) : filteredRuns.length === 0 ? (
                                    <tr>
                                        <td colSpan="7" className="py-10 text-center text-sky-100/65">
                                            No archived scans match your current filter.
                                        </td>
                                    </tr>
                                ) : (
                                    filteredRuns.map((run, idx) => {
                                        const total = Number(run.total_records || 0);
                                        const normal = Number(run.normal_count || 0);
                                        const attacks = Number(run.attack_count || 0);
                                        const density = total > 0 ? ((attacks / total) * 100).toFixed(1) : '0.0';

                                        return (
                                            <tr
                                                key={run.id || idx}
                                                className="hover:bg-white/[0.06] transition-colors"
                                            >
                                                <td className="py-3.5 px-6 text-xs text-sky-100/60">
                                                    #{run.id ?? filteredRuns.length - idx}
                                                </td>
                                                <td className="py-3.5 px-6 text-xs text-slate-300 whitespace-nowrap">
                                                    {run.created_at || run.date || 'Recent'}
                                                </td>
                                                <td className="py-3.5 px-6 text-xs text-white font-semibold">
                                                    {run.filename || 'telemetry_batch.csv'}
                                                </td>
                                                <td className="py-3.5 px-6 text-xs text-slate-200">
                                                    {total.toLocaleString()}
                                                </td>
                                                <td className="py-3.5 px-6 text-xs text-[#10B981]">
                                                    {normal.toLocaleString()}
                                                </td>
                                                <td className="py-3.5 px-6">
                                                    <span
                                                        className={`px-3 py-1 rounded-full text-xs font-semibold ${
                                                            attacks > 0
                                                                ? 'bg-red-500/20 text-[#EF4444] border border-red-400/35'
                                                                : 'bg-emerald-500/20 text-[#10B981] border border-emerald-400/35'
                                                        }`}
                                                    >
                                                        {attacks.toLocaleString()}
                                                    </span>
                                                </td>
                                                <td className="py-3.5 px-6 text-right text-xs text-sky-100/80">
                                                    {density}%
                                                </td>
                                            </tr>
                                        );
                                    })
                                )}
                            </tbody>
                        </table>
                    </div>
                </GlassCard>

            </div>
        </div>
    );
};

export default History;
