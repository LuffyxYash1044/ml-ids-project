import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { BotAvatar } from 'bot-avatars';
import GlassCard from '../components/GlassCard';
import api from '../services/api';

const BOT_OPTIONS = [
    { id: 'droid', label: 'Droid' },
    { id: 'mech', label: 'Mech' },
    { id: 'alien', label: 'Alien' },
    { id: 'ghost', label: 'Ghost' },
    { id: 'star', label: 'Star' },
    { id: 'cat', label: 'Cat' },
    { id: 'hexagon', label: 'Hex' },
    { id: 'clover', label: 'Clover' },
    { id: 'blob', label: 'Blob' },
    { id: 'flower', label: 'Flower' },
];

const Profile = () => {
    const navigate = useNavigate();
    const [loading, setLoading] = useState(true);
    const [isPickerOpen, setIsPickerOpen] = useState(false);
    const [selectedBot, setSelectedBot] = useState(
        () => localStorage.getItem('sentinel_avatar') || 'droid'
    );
    const [shading, setShading] = useState('fabric');

    const [analyst, setAnalyst] = useState({
        username: 'SOC Analyst',
        email: 'analyst@sentinel.local',
        role: 'SOC Analyst • Tier 2',
        joined_at: 'Active Session',
    });
    const [metrics, setMetrics] = useState({
        total_runs: 0,
        total_packets: 0,
        total_attacks: 0,
        active_rules: 0,
    });

    const [passwords, setPasswords] = useState({ current_password: '', new_password: '' });
    const [saving, setSaving] = useState(false);
    const [feedback, setFeedback] = useState(null);

    useEffect(() => {
        const loadProfile = async () => {
            try {
                const res = await api.get('/profile');
                if (res.data?.analyst) {
                    setAnalyst(res.data.analyst);
                    const av = res.data.analyst.avatar || res.data.avatar;
                    if (av) {
                        setSelectedBot(av);
                        localStorage.setItem('sentinel_avatar', av);
                    }
                }
                if (res.data?.metrics) setMetrics(res.data.metrics);
            } catch (err) {
                console.error('Failed to load analyst profile:', err);
            } finally {
                setLoading(false);
            }
        };
        loadProfile();
    }, []);

    const handleSelectAvatar = async (botId) => {
        setSelectedBot(botId);
        localStorage.setItem('sentinel_avatar', botId);
        window.dispatchEvent(new Event('sentinel-avatar-updated'));
        setIsPickerOpen(false);

        try {
            await api.patch('/profile/avatar', { avatar: botId });
        } catch (err) {
            console.error('Failed to persist avatar selection:', err);
        }
    };

    const handlePasswordUpdate = async (e) => {
        e.preventDefault();
        if (saving) return;

        setSaving(true);
        setFeedback(null);
        try {
            const res = await api.patch('/profile/password', passwords);
            setFeedback({ type: 'success', text: res.data?.message || 'Password updated.' });
            setPasswords({ current_password: '', new_password: '' });
        } catch (err) {
            setFeedback({
                type: 'error',
                text: err.response?.data?.error || 'Unable to update password.',
            });
        } finally {
            setSaving(false);
        }
    };

    const handleSignOut = () => {
        localStorage.removeItem('token');
        localStorage.removeItem('access_token');
        localStorage.removeItem('user');
        navigate('/login');
    };

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-x-hidden font-sans">
            
            {/* Ambient Light Orbs (GPU-accelerated radial gradients - zero blur raster cost) */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden select-none">
                <div className="absolute -top-32 left-1/2 -translate-x-1/2 w-[580px] h-[480px] rounded-full bg-[radial-gradient(ellipse_at_center,_rgba(56,189,248,0.14)_0%,_transparent_70%)] will-change-transform" />
                <div className="absolute bottom-4 right-10 w-[480px] h-[420px] rounded-full bg-[radial-gradient(ellipse_at_center,_rgba(16,185,129,0.11)_0%,_transparent_70%)] will-change-transform" />
            </div>

            <div className="relative z-10 max-w-5xl mx-auto space-y-6">

                {/* TOP CENTERED HERO AVATAR STAGE + POP-OUT OVERLAPPING BOT PICKER */}
                <div className="pt-4 pb-2 flex flex-col items-center justify-center">
                    
                    {/* Central Large Circular Frosted Profile Picture */}
                    <div className="relative flex items-center justify-center">
                        {/* Outer Luminous Halo */}
                        <div className="absolute -inset-3 rounded-full bg-gradient-to-tr from-sky-400/20 via-white/5 to-emerald-400/20 blur-lg pointer-events-none" />

                        {/* Circular Frosted Glass Disc (no overflow-hidden so BotAvatar hops freely) */}
                        <div
                            onClick={() => setIsPickerOpen((prev) => !prev)}
                            title="Click to change bot avatar"
                            className="relative w-36 h-36 rounded-full bg-gradient-to-br from-white/[0.14] via-sky-200/[0.06] to-slate-950/80 backdrop-blur-md border-2 border-white/40 shadow-[0_16px_40px_rgba(0,0,0,0.5),inset_0_1px_2px_rgba(255,255,255,0.7)] flex items-center justify-center cursor-pointer transition-transform duration-200 hover:scale-105 will-change-transform"
                        >
                            <BotAvatar
                                type={selectedBot}
                                size={104}
                                state={isPickerOpen ? 'working' : 'default'}
                                shading={shading}
                            />
                        </div>
                    </div>

                    {/* Change Picture & Material Toggle Controls */}
                    <div className="mt-4 flex items-center gap-2.5">
                        <button
                            type="button"
                            onClick={() => setIsPickerOpen((prev) => !prev)}
                            className="px-4 py-1.5 rounded-full bg-white/14 hover:bg-white/24 active:scale-[0.97] border border-white/35 text-xs font-semibold text-white tracking-wide shadow-[inset_0_1px_1px_rgba(255,255,255,0.45)] transition-colors duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300"
                        >
                            {isPickerOpen ? 'Close Avatars' : 'Change Picture'}
                        </button>

                        <button
                            type="button"
                            onClick={() => setShading((s) => (s === 'fabric' ? 'plastic' : 'fabric'))}
                            className="px-3 py-1.5 rounded-full bg-white/[0.07] hover:bg-white/15 border border-white/20 text-[11px] font-mono text-sky-200 transition-colors duration-150 cursor-pointer"
                            title="Switch Plush Fur / Glossy Finish"
                        >
                            {shading === 'fabric' ? 'Plush' : 'Glossy'}
                        </button>
                    </div>

                    {/* Pop-Out Overlapping Circular Avatar Dock (Rendered only when open to eliminate idle canvas load) */}
                    {isPickerOpen && (
                        <div className="mt-5 flex flex-col items-center animate-in fade-in duration-200">
                            <div className="px-6 py-3 rounded-full bg-slate-950/85 backdrop-blur-md border border-white/30 shadow-[0_18px_40px_rgba(0,0,0,0.6),inset_0_1px_1px_rgba(255,255,255,0.4)] flex items-center justify-center flex-wrap sm:flex-nowrap will-change-transform">
                                {BOT_OPTIONS.map((bot, idx) => {
                                    const isSelected = selectedBot === bot.id;
                                    return (
                                        <button
                                            key={bot.id}
                                            type="button"
                                            onClick={() => handleSelectAvatar(bot.id)}
                                            title={`Select ${bot.label} Bot`}
                                            style={{ zIndex: isSelected ? 30 : 10 + idx }}
                                            className={`relative group w-14 h-14 rounded-full flex items-center justify-center transition-transform duration-150 cursor-pointer ${
                                                idx !== 0 ? '-ml-2.5 sm:-ml-3' : ''
                                            } ${
                                                isSelected
                                                    ? 'bg-sky-400/30 border-2 border-sky-300 scale-110 -translate-y-1 shadow-[0_0_16px_rgba(56,189,248,0.5)]'
                                                    : 'bg-slate-900/90 border border-white/30 hover:border-white/80 hover:scale-115 hover:-translate-y-1.5 hover:z-40'
                                            }`}
                                        >
                                            <BotAvatar
                                                type={bot.id}
                                                size={42}
                                                state="default"
                                                shading={shading}
                                            />
                                        </button>
                                    );
                                })}
                            </div>
                            <span className="text-[11px] font-mono text-slate-300/85 mt-2">
                                Click any bot avatar to equip
                            </span>
                        </div>
                    )}
                </div>

                {/* SHIFTED DOWN: Analyst Identity Banner */}
                <GlassCard className="p-6 sm:p-7 flex flex-col sm:flex-row sm:items-center justify-between gap-6">
                    <div>
                        <div className="flex flex-wrap items-center gap-2.5">
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                {analyst.username}
                            </h1>
                            <span className="px-3 py-0.5 rounded-full bg-sky-400/15 border border-sky-300/35 text-sky-200 text-xs font-mono">
                                {analyst.role}
                            </span>
                        </div>
                        <p className="text-sm font-mono text-slate-300 mt-1">{analyst.email}</p>
                        <p className="text-xs font-mono text-[#10B981] mt-1.5 flex items-center gap-2">
                            <span className="w-2 h-2 rounded-full bg-[#10B981] animate-pulse" />
                            JWT Authenticated Session • {analyst.joined_at}
                        </p>
                    </div>

                    <button
                        type="button"
                        onClick={handleSignOut}
                        className="self-start sm:self-center px-5 py-2.5 rounded-full bg-red-500/20 hover:bg-[#EF4444] active:scale-[0.98] text-[#EF4444] hover:text-white border border-red-400/40 text-xs font-semibold tracking-wide transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-300"
                    >
                        Sign Out Session
                    </button>
                </GlassCard>

                {/* Personal Analyst Telemetry */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Scans Executed</p>
                        {loading ? (
                            <div className="h-8 w-20 rounded-xl bg-white/15 animate-pulse mt-2" />
                        ) : (
                            <p className="text-2xl font-bold text-white font-mono tabular-nums mt-2">
                                {Number(metrics.total_runs).toLocaleString()}
                            </p>
                        )}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Packets Audited</p>
                        {loading ? (
                            <div className="h-8 w-24 rounded-xl bg-white/15 animate-pulse mt-2" />
                        ) : (
                            <p className="text-2xl font-bold text-sky-300 font-mono tabular-nums mt-2">
                                {Number(metrics.total_packets).toLocaleString()}
                            </p>
                        )}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Threats Detected</p>
                        {loading ? (
                            <div className="h-8 w-20 rounded-xl bg-white/15 animate-pulse mt-2" />
                        ) : (
                            <p className="text-2xl font-bold text-[#EF4444] font-mono tabular-nums mt-2">
                                {Number(metrics.total_attacks).toLocaleString()}
                            </p>
                        )}
                    </GlassCard>

                    <GlassCard hoverGlow={true} className="p-5">
                        <p className="text-xs font-mono uppercase tracking-wider text-slate-300">Active SOAR Rules</p>
                        {loading ? (
                            <div className="h-8 w-20 rounded-xl bg-white/15 animate-pulse mt-2" />
                        ) : (
                            <p className="text-2xl font-bold text-[#10B981] font-mono tabular-nums mt-2">
                                {Number(metrics.active_rules).toLocaleString()}
                            </p>
                        )}
                    </GlassCard>
                </div>

                {/* Security Credentials Card */}
                <GlassCard className="p-6">
                    <div className="mb-4">
                        <h2 className="text-base font-semibold tracking-tight text-white">
                            Analyst Credential Rotation
                        </h2>
                        <p className="text-xs text-slate-300/85 mt-0.5">
                            Update your SQLite login password for this SentinelIDS workspace
                        </p>
                    </div>

                    {feedback && (
                        <div
                            className={`mb-4 px-4 py-2.5 rounded-xl border text-xs font-mono flex items-center justify-between ${
                                feedback.type === 'error'
                                    ? 'bg-red-500/15 border-red-400/35 text-red-200'
                                    : 'bg-emerald-500/15 border-emerald-400/35 text-emerald-200'
                            }`}
                        >
                            <span>{feedback.text}</span>
                            <button
                                type="button"
                                onClick={() => setFeedback(null)}
                                className="ml-3 text-white/75 hover:text-white cursor-pointer"
                            >
                                ✕
                            </button>
                        </div>
                    )}

                    <form onSubmit={handlePasswordUpdate} className="grid grid-cols-1 sm:grid-cols-3 gap-4 items-end">
                        <div>
                            <label className="block text-xs font-mono text-slate-300 mb-1.5">
                                Current Password
                            </label>
                            <input
                                type="password"
                                required
                                value={passwords.current_password}
                                onChange={(e) =>
                                    setPasswords({ ...passwords, current_password: e.target.value })
                                }
                                placeholder="••••••••"
                                className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-white/65 focus:outline-none"
                            />
                        </div>

                        <div>
                            <label className="block text-xs font-mono text-slate-300 mb-1.5">
                                New Password (Min 8 chars)
                            </label>
                            <input
                                type="password"
                                required
                                minLength={8}
                                value={passwords.new_password}
                                onChange={(e) =>
                                    setPasswords({ ...passwords, new_password: e.target.value })
                                }
                                placeholder="••••••••"
                                className="w-full bg-slate-900/80 border border-white/25 rounded-xl px-3.5 py-2.5 text-sm text-white placeholder-slate-400 focus:border-white/65 focus:outline-none"
                            />
                        </div>

                        <button
                            type="submit"
                            disabled={saving}
                            className="py-2.5 px-5 rounded-full bg-white hover:bg-sky-100 active:scale-[0.98] disabled:opacity-50 text-slate-950 font-semibold text-xs tracking-wide transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-300"
                        >
                            {saving ? 'Updating...' : 'Update Password'}
                        </button>
                    </form>
                </GlassCard>

            </div>
        </div>
    );
};

export default Profile;
