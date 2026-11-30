import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
    ResponsiveContainer,
    AreaChart,
    Area,
    BarChart,
    Bar,
    XAxis,
    YAxis,
    Tooltip,
    CartesianGrid,
    Cell
} from 'recharts';
import GlassCard from '../components/GlassCard';
import api from '../services/api';

const Dashboard = () => {
    const [runs, setRuns] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        const fetchDashboardData = async () => {
            try {
                const res = await api.get('/history');
                setRuns(res.data.runs || res.data || []);
            } catch (err) {
                console.error('Failed to load dashboard telemetry:', err);
            } finally {
                setLoading(false);
            }
        };
        fetchDashboardData();
    }, []);

    const totalPackets = runs.reduce((acc, r) => acc + (r.total_records || 0), 0);
    const totalNormal = runs.reduce((acc, r) => acc + (r.normal_count || 0), 0);
    const totalAttacks = runs.reduce((acc, r) => acc + (r.attack_count || 0), 0);
    const detectionRate = totalPackets > 0 ? ((totalAttacks / totalPackets) * 100).toFixed(1) : '0.0';

    const trendData = [...runs]
        .slice(0, 7)
        .reverse()
        .map((r, idx) => ({
            name: r.filename ? r.filename.replace(/\.csv$/i, '').slice(0, 12) : `Scan #${idx + 1}`,
            Normal: r.normal_count || 0,
            Attacks: r.attack_count || 0,
        }));

    const distributionData = [
        { name: 'Normal Traffic', value: totalNormal, color: '#10B981' },
        { name: 'Flagged Intrusions', value: totalAttacks, color: '#EF4444' },
    ];

    const glassTooltipStyle = {
        backgroundColor: 'rgba(11, 15, 25, 0.86)',
        backdropFilter: 'blur(16px)',
        WebkitBackdropFilter: 'blur(16px)',
        border: '1px solid rgba(255, 255, 255, 0.28)',
        borderRadius: '16px',
        boxShadow: '0 8px 32px rgba(0, 0, 0, 0.5), inset 0 1px 1px rgba(255, 255, 255, 0.35)',
        color: '#F8FAFC',
        fontSize: '12px',
        fontVariantNumeric: 'tabular-nums',
    };

    const renderKpiValue = (value, colorClass = 'text-white') => {
        if (loading) {
            return <div className="h-9 w-28 rounded-xl bg-white/15 animate-pulse mt-2.5" />;
        }
        return (
            <p className={`text-3xl font-bold font-mono tabular-nums tracking-tight mt-2.5 ${colorClass}`}>
                {value}
            </p>
        );
    };

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-hidden font-sans">
            
            {/* Ambient Light Orbs */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden">
                <div className="absolute -top-24 left-1/4 w-[460px] h-[460px] rounded-full bg-sky-400/14 blur-[130px]" />
                <div className="absolute top-1/3 right-12 w-[420px] h-[420px] rounded-full bg-emerald-400/11 blur-[130px]" />
                <div className="absolute -bottom-28 left-12 w-[500px] h-[500px] rounded-full bg-indigo-500/14 blur-[140px]" />
            </div>

            <div className="relative z-10 max-w-7xl mx-auto space-y-7">
                
                {/* Top Frosted Command Header */}
                <GlassCard className="p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                    <div>
                        <div className="flex items-center gap-2.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-sky-300 shadow-[0_0_10px_#7dd3fc] animate-pulse" />
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                SentinelIDS Command Overview
                            </h1>
                        </div>
                        <p className="text-sm text-slate-300/90 mt-1">
                            Random Forest intrusion telemetry, model confidence metrics, and autonomous SOAR status
                        </p>
                    </div>

                    <div className="flex items-center gap-3">
                        <Link
                            to="/workspace"
                            className="px-4 py-2.5 rounded-full bg-white/12 hover:bg-white/22 active:scale-[0.98] border border-white/30 text-white text-xs font-semibold tracking-wide transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300/70"
                        >
                            + Upload CSV Scan
                        </Link>
                        <Link
                            to="/live"
                            className="px-5 py-2.5 rounded-full bg-[#10B981] hover:bg-emerald-400 active:scale-[0.98] text-slate-950 text-xs font-bold tracking-wide transition-all shadow-[0_0_20px_rgba(16,185,129,0.3)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
                        >
                            Launch Live Stream
                        </Link>
                    </div>
                </GlassCard>

                {/* 4 Tactile Frosted KPI Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                    <GlassCard hoverGlow={true} className="p-6">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">
                            Total Packets Scanned
                        </p>
                        {renderKpiValue(totalPackets.toLocaleString())}
                        <p className="text-xs text-sky-200/85 mt-2 font-mono tabular-nums">
                            Across {runs.length} recorded batch runs
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-6">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">
                            Benign / Normal Flows
                        </p>
                        {renderKpiValue(totalNormal.toLocaleString(), 'text-[#10B981]')}
                        <p className="text-xs text-emerald-200/85 mt-2 font-mono">
                            Verified baseline traffic
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-6">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">
                            Intrusions Flagged
                        </p>
                        {renderKpiValue(totalAttacks.toLocaleString(), 'text-[#EF4444]')}
                        <p className="text-xs text-red-200/85 mt-2 font-mono tabular-nums">
                            {detectionRate}% anomaly density
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-6">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">
                            Model Engine Status
                        </p>
                        {renderKpiValue('99.4%', 'text-sky-300')}
                        <p className="text-xs text-sky-200/85 mt-2 font-mono">
                            RF Classifier • NSL-KDD Ready
                        </p>
                    </GlassCard>
                </div>

                {/* Middle Charts Row */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    
                    <GlassCard className="lg:col-span-2 p-6">
                        <div className="flex items-center justify-between mb-5">
                            <div>
                                <h2 className="text-base font-semibold tracking-tight text-white">
                                    Scan Telemetry Timeline
                                </h2>
                                <p className="text-xs text-slate-300/85 mt-0.5">
                                    Normal vs. malicious packet volume across recent uploads
                                </p>
                            </div>
                            <span className="px-3 py-1 rounded-full bg-white/10 border border-white/20 text-[11px] font-mono text-sky-200">
                                LAST 7 RUNS
                            </span>
                        </div>

                        {trendData.length === 0 ? (
                            <div className="h-64 flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/15 bg-white/[0.02] text-center px-6">
                                <p className="text-sm font-medium text-slate-200">No timeline telemetry yet</p>
                                <p className="text-xs text-slate-400 mt-1">
                                    Run your first CSV batch scan in Traffic Analysis to populate trend curves.
                                </p>
                            </div>
                        ) : (
                            <div className="h-64 w-full">
                                <ResponsiveContainer width="100%" height="100%">
                                    <AreaChart data={trendData}>
                                        <defs>
                                            <linearGradient id="glassEmerald" x1="0" y1="0" x2="0" y2="1">
                                                <stop offset="5%" stopColor="#10B981" stopOpacity={0.42} />
                                                <stop offset="95%" stopColor="#10B981" stopOpacity={0.0} />
                                            </linearGradient>
                                            <linearGradient id="glassCrimson" x1="0" y1="0" x2="0" y2="1">
                                                <stop offset="5%" stopColor="#EF4444" stopOpacity={0.42} />
                                                <stop offset="95%" stopColor="#EF4444" stopOpacity={0.0} />
                                            </linearGradient>
                                        </defs>
                                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                                        <XAxis dataKey="name" stroke="#CBD5E1" fontSize={11} />
                                        <YAxis stroke="#CBD5E1" fontSize={11} />
                                        <Tooltip contentStyle={glassTooltipStyle} />
                                        <Area
                                            type="monotone"
                                            dataKey="Normal"
                                            stroke="#10B981"
                                            strokeWidth={2}
                                            fillOpacity={1}
                                            fill="url(#glassEmerald)"
                                        />
                                        <Area
                                            type="monotone"
                                            dataKey="Attacks"
                                            stroke="#EF4444"
                                            strokeWidth={2}
                                            fillOpacity={1}
                                            fill="url(#glassCrimson)"
                                        />
                                    </AreaChart>
                                </ResponsiveContainer>
                            </div>
                        )}
                    </GlassCard>

                    <GlassCard className="p-6 flex flex-col justify-between">
                        <div>
                            <h2 className="text-base font-semibold tracking-tight text-white">
                                Aggregate Traffic Split
                            </h2>
                            <p className="text-xs text-slate-300/85 mt-0.5">
                                Cumulative benign vs. intrusion ratio
                            </p>
                        </div>

                        <div className="h-56 w-full my-2">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={distributionData} layout="vertical" margin={{ left: 8, right: 20 }}>
                                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" horizontal={false} />
                                    <XAxis type="number" stroke="#CBD5E1" fontSize={11} />
                                    <YAxis type="category" dataKey="name" stroke="#F1F5F9" fontSize={11} width={112} />
                                    <Tooltip contentStyle={glassTooltipStyle} cursor={{ fill: 'rgba(255,255,255,0.05)' }} />
                                    <Bar dataKey="value" radius={[0, 10, 10, 0]} barSize={24}>
                                        {distributionData.map((entry, idx) => (
                                            <Cell key={idx} fill={entry.color} />
                                        ))}
                                    </Bar>
                                </BarChart>
                            </ResponsiveContainer>
                        </div>

                        <div className="pt-3 border-t border-white/15 flex items-center justify-between text-xs font-mono text-slate-300">
                            <span>SOAR Auto-Shield</span>
                            <Link to="/soar" className="text-sky-300 hover:text-white underline underline-offset-4">
                                Manage Playbooks →
                            </Link>
                        </div>
                    </GlassCard>
                </div>

                {/* Bottom Recent Scans Table */}
                <GlassCard className="overflow-hidden">
                    <div className="px-6 py-4 border-b border-white/15 flex items-center justify-between">
                        <h2 className="text-base font-semibold tracking-tight text-white">Recent Forensic Scans</h2>
                        <Link to="/history" className="text-xs font-mono text-sky-300 hover:text-white">
                            View Full Archive →
                        </Link>
                    </div>

                    <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse">
                            <thead>
                                <tr className="bg-white/[0.04] border-b border-white/15 text-[11px] font-mono uppercase tracking-wider text-slate-300">
                                    <th className="py-3.5 px-6">Dataset File</th>
                                    <th className="py-3.5 px-6">Records</th>
                                    <th className="py-3.5 px-6">Normal</th>
                                    <th className="py-3.5 px-6">Attacks</th>
                                    <th className="py-3.5 px-6 text-right">Timestamp</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-white/10 text-sm font-mono tabular-nums">
                                {runs.length === 0 ? (
                                    <tr>
                                        <td colSpan="5" className="py-8 text-center text-slate-300/80 font-sans text-sm">
                                            No scans indexed yet. Upload an NSL-KDD CSV in Traffic Analysis to populate telemetry.
                                        </td>
                                    </tr>
                                ) : (
                                    runs.slice(0, 5).map((run, idx) => (
                                        <tr key={run.id || idx} className="hover:bg-white/[0.06] transition-colors">
                                            <td className="py-3.5 px-6 text-white font-medium">{run.filename}</td>
                                            <td className="py-3.5 px-6 text-slate-200">
                                                {Number(run.total_records || 0).toLocaleString()}
                                            </td>
                                            <td className="py-3.5 px-6 text-[#10B981]">
                                                {Number(run.normal_count || 0).toLocaleString()}
                                            </td>
                                            <td className="py-3.5 px-6">
                                                <span
                                                    className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                                                        run.attack_count > 0
                                                            ? 'bg-red-500/20 text-[#EF4444] border border-red-400/35'
                                                            : 'bg-emerald-500/20 text-[#10B981] border border-emerald-400/35'
                                                    }`}
                                                >
                                                    {Number(run.attack_count || 0).toLocaleString()}
                                                </span>
                                            </td>
                                            <td className="py-3.5 px-6 text-right text-xs text-slate-300">
                                                {run.created_at}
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

export default Dashboard;
