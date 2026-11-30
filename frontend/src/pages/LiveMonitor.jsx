import React, { useState, useEffect, useRef } from 'react';
import { io } from 'socket.io-client';
import { AreaChart, Area, Grid, XAxis, YAxis } from '../components/charts/area-chart';
import { ChartTooltip } from '../components/charts/tooltip';
import GlassCard from '../components/GlassCard';
import api from '../services/api';

const SOCKET_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';

const generateInitialTicks = () => {
    const ticks = [];
    const now = new Date();
    for (let i = 29; i >= 0; i--) {
        const t = new Date(now.getTime() - i * 1000);
        ticks.push({
            date: t,
            time: t.toTimeString().split(' ')[0],
            total: 0,
            threats: 0,
        });
    }
    return ticks;
};

const LiveMonitor = () => {
    const [isConnected, setIsConnected] = useState(false);
    const [isStreaming, setIsStreaming] = useState(false);
    const [packets, setPackets] = useState([]);
    const [stats, setStats] = useState({ total: 0, normal: 0, attacks: 0, mitigated: 0 });
    const [latestMitigation, setLatestMitigation] = useState(null);
    const [manualBlocked, setManualBlocked] = useState({});
    const [chartData, setChartData] = useState(generateInitialTicks);

    const socketRef = useRef(null);
    const pendingPacketsRef = useRef(0);
    const pendingThreatsRef = useRef(0);

    // 1-Second heartbeat loop to aggregate packets into the smooth oscilloscope timeline
    useEffect(() => {
        const interval = setInterval(() => {
            const now = new Date();
            const timeStr = now.toTimeString().split(' ')[0];
            const currentTotal = pendingPacketsRef.current;
            const currentThreats = pendingThreatsRef.current;

            // Reset pending second batch
            pendingPacketsRef.current = 0;
            pendingThreatsRef.current = 0;

            setChartData((prev) => [
                ...prev.slice(1),
                {
                    date: now,
                    time: timeStr,
                    total: currentTotal,
                    threats: currentThreats
                }
            ]);
        }, 1000);

        return () => clearInterval(interval);
    }, []);

    useEffect(() => {
        const socket = io(SOCKET_URL, {
            transports: ['websocket', 'polling'],
        });
        socketRef.current = socket;

        socket.on('connect', () => setIsConnected(true));
        socket.on('disconnect', () => {
            setIsConnected(false);
            setIsStreaming(false);
        });

        const handlePacket = (packet) => {
            const isNormal = String(packet.prediction || '').toLowerCase() === 'normal';
            const isMitigated = Boolean(packet.soar_action?.mitigated);

            // Buffer into 1s aggregation ticker
            pendingPacketsRef.current += 1;
            if (!isNormal) {
                pendingThreatsRef.current += 1;
            }

            setPackets((prev) => [packet, ...prev.slice(0, 79)]);

            setStats((prev) => ({
                total: prev.total + 1,
                normal: prev.normal + (isNormal ? 1 : 0),
                attacks: prev.attacks + (isNormal ? 0 : 1),
                mitigated: prev.mitigated + (isMitigated ? 1 : 0),
            }));

            if (isMitigated) {
                setLatestMitigation({
                    time: packet.timestamp || new Date().toLocaleTimeString(),
                    policy: packet.soar_action.policy_name || 'Autonomous Defense Policy',
                    rule: packet.soar_action.firewall_rule || 'iptables -A INPUT -j DROP',
                    prediction: packet.prediction,
                    confidence: packet.confidence,
                });
            }
        };

        socket.on('packet_update', handlePacket);
        socket.on('new_packet', handlePacket);

        socket.on('stream_complete', () => setIsStreaming(false));

        return () => {
            if (typeof socket.disconnect === 'function') {
                socket.disconnect();
            }
        };
    }, []);

    const handleStartStream = () => {
        if (!socketRef.current) return;
        setIsStreaming(true);
        socketRef.current.emit('start_stream', { user_id: 1 });
    };

    const handleStopStream = () => {
        if (!socketRef.current) return;
        setIsStreaming(false);
        socketRef.current.emit('stop_stream');
    };

    const handleClearFeed = () => {
        setPackets([]);
        setStats({ total: 0, normal: 0, attacks: 0, mitigated: 0 });
        setLatestMitigation(null);
        setManualBlocked({});
        setChartData(generateInitialTicks());
    };

    const handleManualBlock = async (pkt, idx) => {
        if (manualBlocked[idx]) return;
        try {
            await api.post('/soar/mitigate', {
                protocol_type: pkt.protocol_type || pkt.protocol || 'tcp',
                service: pkt.service || 'http',
                flag: pkt.flag || 'S0',
                prediction: pkt.prediction || 'Attack',
                confidence: pkt.confidence || 99.0,
                action_type: 'DROP_FLOW',
            });
            setManualBlocked((prev) => ({ ...prev, [idx]: true }));
            setStats((prev) => ({ ...prev, mitigated: prev.mitigated + 1 }));
        } catch (err) {
            console.error('Manual live block failed:', err);
        }
    };

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-hidden font-sans">
            
            {/* Ambient Light Orbs for Glass Refraction */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden">
                <div className="absolute -top-24 left-1/4 w-[480px] h-[480px] rounded-full bg-emerald-400/14 blur-[130px]" />
                <div className="absolute top-1/3 right-12 w-[420px] h-[420px] rounded-full bg-sky-400/15 blur-[130px]" />
                <div className="absolute -bottom-24 left-12 w-[480px] h-[480px] rounded-full bg-indigo-500/15 blur-[140px]" />
            </div>

            <div className="relative z-10 max-w-7xl mx-auto space-y-6">
                
                {/* Frosted Telemetry Header & Stream Controls */}
                <GlassCard className="p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                    <div>
                        <div className="flex flex-wrap items-center gap-3">
                            <span
                                className={`w-2.5 h-2.5 rounded-full ${
                                    isStreaming
                                        ? 'bg-[#10B981] shadow-[0_0_12px_#10B981] animate-ping'
                                        : isConnected
                                        ? 'bg-sky-300 shadow-[0_0_10px_#7dd3fc]'
                                        : 'bg-red-400'
                                }`}
                            />
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                Live Network Threat Monitor
                            </h1>
                            <span className="px-3 py-0.5 rounded-full bg-white/10 border border-white/25 text-[11px] font-mono text-sky-200">
                                {isStreaming ? 'STREAMING LIVE' : isConnected ? 'SOCKET READY' : 'OFFLINE'}
                            </span>
                        </div>
                        <p className="text-sm text-slate-300/90 mt-1">
                            Real-time WebSocket packet classification with autonomous SOAR firewall enforcement
                        </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                        {!isStreaming ? (
                            <button
                                type="button"
                                onClick={handleStartStream}
                                aria-label="Start Simulation / Live Stream"
                                className="px-5 py-2.5 rounded-full bg-[#10B981] hover:bg-emerald-400 active:scale-[0.98] text-slate-950 font-bold text-xs tracking-wide shadow-[0_0_20px_rgba(16,185,129,0.35)] transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
                            >
                                ▶ Start Live Stream
                            </button>
                        ) : (
                            <button
                                type="button"
                                onClick={handleStopStream}
                                aria-label="Pause Simulation / Live Stream"
                                className="px-5 py-2.5 rounded-full bg-[#EF4444] hover:bg-red-500 active:scale-[0.98] text-white font-bold text-xs tracking-wide shadow-[0_0_20px_rgba(239,68,68,0.35)] transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-300"
                            >
                                ■ Pause Stream
                            </button>
                        )}

                        <button
                            type="button"
                            onClick={handleClearFeed}
                            className="px-4 py-2.5 rounded-full bg-white/12 hover:bg-white/22 active:scale-[0.98] border border-white/25 text-xs font-mono text-white transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300"
                        >
                            Clear Feed
                        </button>
                    </div>
                </GlassCard>

                {/* Live SOAR Auto-Containment Banner */}
                {latestMitigation && (
                    <GlassCard className="p-4 border-emerald-400/45 from-emerald-400/20 via-sky-200/10 to-slate-950/65 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                        <div className="flex items-start gap-3">
                            <span className="mt-1.5 w-2.5 h-2.5 rounded-full bg-[#10B981] animate-ping shrink-0" />
                            <div>
                                <div className="flex flex-wrap items-center gap-2.5">
                                    <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#10B981]">
                                        SOAR Auto-Containment Triggered ({latestMitigation.policy})
                                    </span>
                                    <span className="text-[11px] font-mono tabular-nums text-slate-300">
                                        {latestMitigation.time}
                                    </span>
                                </div>
                                <p className="text-xs font-mono text-white mt-1 break-all">
                                    {latestMitigation.rule}
                                </p>
                            </div>
                        </div>

                        <span className="shrink-0 px-3.5 py-1.5 rounded-full bg-[#10B981]/25 border border-emerald-300/40 text-[#10B981] text-xs font-mono tabular-nums font-semibold">
                            {stats.mitigated.toLocaleString()} Live Flows Blocked
                        </span>
                    </GlassCard>
                )}

                {/* 4 Tactile Real-Time KPI Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Packets Observed</p>
                        <p className="text-3xl font-bold text-white font-mono tabular-nums tracking-tight mt-2">
                            {stats.total.toLocaleString()}
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Benign Traffic</p>
                        <p className="text-3xl font-bold text-[#10B981] font-mono tabular-nums tracking-tight mt-2">
                            {stats.normal.toLocaleString()}
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Live Attacks Flagged</p>
                        <p className="text-3xl font-bold text-[#EF4444] font-mono tabular-nums tracking-tight mt-2">
                            {stats.attacks.toLocaleString()}
                        </p>
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">SOAR Flows Blocked</p>
                        <p className="text-3xl font-bold text-sky-300 font-mono tabular-nums tracking-tight mt-2">
                            {stats.mitigated.toLocaleString()}
                        </p>
                    </GlassCard>
                </div>

                {/* Frosted Real-Time Traffic Timeline Area Graph Powered by @bklit/area-chart */}
                <GlassCard className="p-6">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-5">
                        <div>
                            <h2 className="text-base font-semibold text-white tracking-wide">
                                Real-Time Traffic Oscilloscope
                            </h2>
                            <p className="text-xs font-mono text-slate-300/85 mt-0.5">
                                Live stream packets vs. anomalous threats per tick (last 30 seconds)
                            </p>
                        </div>
                        <div className="flex items-center gap-4 text-xs font-mono tabular-nums">
                            <span className="flex items-center gap-1.5 text-[#10B981]">
                                <span className="w-2.5 h-2.5 rounded-full bg-[#10B981]" />
                                Total Packets
                            </span>
                            <span className="flex items-center gap-1.5 text-[#EF4444]">
                                <span className="w-2.5 h-2.5 rounded-full bg-[#EF4444]" />
                                Attacks Flagged
                            </span>
                        </div>
                    </div>

                    <div className="w-full h-64 sm:h-72">
                        <AreaChart
                            data={chartData}
                            xDataKey="date"
                            aspectRatio="auto"
                            className="h-full w-full"
                            style={{ height: '100%', minHeight: '260px' }}
                            margin={{ top: 20, right: 24, bottom: 36, left: 44 }}
                        >
                            <Grid horizontal={true} vertical={false} stroke="rgba(255, 255, 255, 0.08)" />
                            <YAxis numTicks={5} className="text-slate-300 font-mono text-[11px]" />
                            <Area
                                dataKey="total"
                                stroke="#10B981"
                                fill="#10B981"
                                fillOpacity={0.25}
                                strokeWidth={2}
                            />
                            <Area
                                dataKey="threats"
                                stroke="#EF4444"
                                fill="#EF4444"
                                fillOpacity={0.35}
                                strokeWidth={2}
                            />
                            <XAxis
                                labels={chartData.map((d) => d.time)}
                                numTicks={6}
                                className="text-slate-300 font-mono text-[11px]"
                            />
                            <ChartTooltip />
                        </AreaChart>
                    </div>
                </GlassCard>

                {/* Frosted Live Packet Stream Table */}
                <GlassCard className="overflow-hidden">
                    <div className="px-6 py-4 border-b border-white/15 bg-white/[0.03] flex items-center justify-between">
                        <h2 className="text-base font-semibold tracking-tight text-white">
                            Real-Time Packet Telemetry Stream
                        </h2>
                        <span className="text-xs font-mono tabular-nums text-slate-300">
                            Showing latest {packets.length} frames
                        </span>
                    </div>

                    <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
                        <table className="w-full text-left border-collapse">
                            <thead className="sticky top-0 bg-[#0B0F19]/90 backdrop-blur-xl z-10">
                                <tr className="border-b border-white/15 text-[11px] font-mono uppercase tracking-wider text-slate-300">
                                    <th className="py-3.5 px-5">Time</th>
                                    <th className="py-3.5 px-5">Proto / Service</th>
                                    <th className="py-3.5 px-5">TCP Flag</th>
                                    <th className="py-3.5 px-5">Bytes (Src / Dst)</th>
                                    <th className="py-3.5 px-5">Verdict</th>
                                    <th className="py-3.5 px-5">Confidence</th>
                                    <th className="py-3.5 px-5 text-right">Containment Status</th>
                                </tr>
                            </thead>

                            <tbody className="divide-y divide-white/10 text-sm font-mono tabular-nums">
                                {packets.length === 0 ? (
                                    <tr>
                                        <td colSpan="7" className="py-12 text-center text-slate-300/80 font-sans text-sm">
                                            Click <strong className="text-white">Start Live Stream</strong> above to begin real-time WebSocket intrusion telemetry.
                                        </td>
                                    </tr>
                                ) : (
                                    packets.map((pkt, idx) => {
                                        const isNormal = String(pkt.prediction || '').toLowerCase() === 'normal';
                                        const autoMitigated = Boolean(pkt.soar_action?.mitigated);
                                        const manuallyBlocked = Boolean(manualBlocked[idx]);

                                        return (
                                            <tr
                                                key={`${pkt.timestamp}-${idx}`}
                                                className={`transition-colors ${
                                                    !isNormal
                                                        ? 'bg-red-500/[0.07] hover:bg-red-500/[0.13]'
                                                        : 'hover:bg-white/[0.05]'
                                                }`}
                                            >
                                                <td className="py-3 px-5 text-xs text-slate-300 whitespace-nowrap">
                                                    {pkt.timestamp}
                                                </td>

                                                <td className="py-3 px-5 text-xs text-white whitespace-nowrap">
                                                    <span className="uppercase font-semibold text-sky-300">
                                                        {pkt.protocol_type || pkt.protocol || 'TCP'}
                                                    </span>
                                                    <span className="text-slate-300"> / {pkt.service || 'http'}</span>
                                                </td>

                                                <td className="py-3 px-5 text-xs">
                                                    <span
                                                        className={`px-2 py-0.5 rounded bg-white/10 border border-white/20 ${
                                                            String(pkt.flag).toUpperCase() === 'S0'
                                                                ? 'text-amber-300 border-amber-400/35'
                                                                : 'text-slate-100'
                                                        }`}
                                                    >
                                                        {pkt.flag || 'SF'}
                                                    </span>
                                                </td>

                                                <td className="py-3 px-5 text-xs text-slate-200 whitespace-nowrap">
                                                    {Number(pkt.src_bytes || 0).toLocaleString()}B /{' '}
                                                    {Number(pkt.dst_bytes || 0).toLocaleString()}B
                                                </td>

                                                <td className="py-3 px-5 whitespace-nowrap">
                                                    <span
                                                        className={`px-3 py-1 rounded-full text-xs font-semibold ${
                                                            isNormal
                                                                ? 'bg-emerald-500/20 text-[#10B981] border border-emerald-400/35'
                                                                : 'bg-red-500/20 text-[#EF4444] border border-red-400/35'
                                                        }`}
                                                    >
                                                        {pkt.prediction}
                                                    </span>
                                                </td>

                                                <td className="py-3 px-5 text-xs text-white whitespace-nowrap">
                                                    {pkt.confidence}%
                                                </td>

                                                <td className="py-3 px-5 text-right whitespace-nowrap">
                                                    {isNormal ? (
                                                        <span className="text-xs text-slate-400">Normal Flow</span>
                                                    ) : autoMitigated ? (
                                                        <span
                                                            title={pkt.soar_action.firewall_rule}
                                                            className="px-3 py-1 rounded-full bg-emerald-500/20 border border-emerald-400/40 text-[#10B981] text-[11px] font-semibold"
                                                        >
                                                            Auto-Blocked • {pkt.soar_action.action_type}
                                                        </span>
                                                    ) : manuallyBlocked ? (
                                                        <span className="px-3 py-1 rounded-full bg-sky-500/20 border border-sky-400/40 text-sky-300 text-[11px] font-semibold">
                                                            Blocked ✓
                                                        </span>
                                                    ) : (
                                                        <button
                                                            type="button"
                                                            onClick={() => handleManualBlock(pkt, idx)}
                                                            className="px-3 py-1 rounded-full bg-red-500/20 hover:bg-[#EF4444] active:scale-95 text-[#EF4444] hover:text-white border border-red-400/35 text-[11px] font-semibold transition-all cursor-pointer"
                                                        >
                                                            Block Flow
                                                        </button>
                                                    )}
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

export default LiveMonitor;
