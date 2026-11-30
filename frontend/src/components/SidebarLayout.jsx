import React, { useState, useEffect } from 'react';
import { Outlet, NavLink, Link, useNavigate, useLocation } from 'react-router-dom';
import { BotAvatar } from 'bot-avatars';
import SecurityCopilot from './SecurityCopilot';

const NAV_ITEMS = [
    { label: 'SENTINEL.AI', path: '/dashboard', tag: '01' },
    { label: 'LIVE MONITOR', path: '/live', tag: '02' },
    { label: 'TRAFFIC ANALYSIS', path: '/workspace', tag: '03' },
    { label: 'SCAN HISTORY', path: '/history', tag: '04' },
    { label: 'MODEL INSIGHTS', path: '/insights', tag: '05' },
    { label: 'SOAR DEFENSE', path: '/soar', tag: '06' },
    { label: 'ANALYST PROFILE', path: '/profile', tag: '07' },
];

// Organic brush-stroke SVG underline matching the video's hover effect
const BrushUnderline = ({ active }) => (
    <svg
        viewBox="0 0 220 14"
        fill="none"
        preserveAspectRatio="none"
        className={`w-full h-3 mt-1 transition-all duration-300 ease-out origin-left ${
            active ? 'opacity-100 scale-x-100' : 'opacity-0 scale-x-0 group-hover:opacity-100 group-hover:scale-x-100'
        }`}
    >
        <path
            d="M2 9.5C58 4.2 146 2.8 218 8.5C168 10.5 72 11.2 14 12.2"
            stroke="#10B981"
            strokeWidth="2.8"
            strokeLinecap="round"
        />
    </svg>
);

const SidebarLayout = () => {
    const [isOpen, setIsOpen] = useState(false);
    const navigate = useNavigate();
    const location = useLocation();

    const handleLogout = () => {
        localStorage.removeItem('jwt_token');
        localStorage.removeItem('token');
        localStorage.removeItem('access_token');
        localStorage.removeItem('user');
        localStorage.removeItem('user_id');
        navigate('/login');
    };

    let storedUser = null;
    try {
        storedUser = JSON.parse(localStorage.getItem('user') || '{}');
    } catch (e) {
        storedUser = {};
    }
    const username = storedUser?.username || (storedUser?.email ? storedUser.email.split('@')[0] : 'Analyst');
    const initials = (username || 'SA')
        .split(/[\s._-]+/)
        .slice(0, 2)
        .map((part) => part[0]?.toUpperCase())
        .join('');

    const [avatar, setAvatar] = useState(() => localStorage.getItem('sentinel_avatar') || 'droid');

    useEffect(() => {
        const syncAvatar = () => setAvatar(localStorage.getItem('sentinel_avatar') || 'droid');
        window.addEventListener('sentinel-avatar-updated', syncAvatar);
        return () => window.removeEventListener('sentinel-avatar-updated', syncAvatar);
    }, []);

    return (
        <div className="flex min-h-screen bg-[#0B0F19] text-slate-100 font-sans relative overflow-x-hidden">
            
            {/* 1. FIXED SLIM LEFT RAIL (Always visible) */}
            <aside className="fixed top-0 left-0 z-50 h-screen w-11 bg-[#0E131F] border-r border-slate-800/90 flex flex-col items-center py-5 select-none">
                
                {/* Top Expand / Collapse Chevron */}
                <button
                    onClick={() => setIsOpen(!isOpen)}
                    aria-label={isOpen ? 'Collapse navigation' : 'Expand navigation'}
                    className="w-8 h-8 flex items-center justify-center rounded-md text-[#10B981] hover:bg-emerald-500/10 transition-colors cursor-pointer"
                >
                    <svg
                        className={`w-5 h-5 transition-transform duration-300 ${isOpen ? 'rotate-180' : 'rotate-0'}`}
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2.5"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                    >
                        <polyline points="9 18 15 12 9 6" />
                    </svg>
                </button>

                {/* Vertical Rotated CTA Link (Matches "SCHEDULE YOUR VIBE CHECK" rail strip) */}
                <Link
                    to="/live"
                    onClick={() => setIsOpen(false)}
                    style={{ writingMode: 'vertical-rl' }}
                    className="mt-10 rotate-180 text-[11px] font-mono font-semibold tracking-[0.22em] text-[#10B981] hover:text-emerald-300 underline underline-offset-4 decoration-[#10B981]/60 transition-colors uppercase"
                >
                    LIVE THREAT MONITOR
                </Link>

                {/* Bottom Analyst Avatar & Status Pulse Dot */}
                <div className="mt-auto flex flex-col items-center gap-3">
                    <Link
                        to="/profile"
                        className={`w-8 h-8 rounded-lg border flex items-center justify-center transition-all cursor-pointer ${
                            location.pathname === '/profile'
                                ? 'bg-emerald-500/25 border-emerald-400 text-emerald-300 shadow-[0_0_10px_rgba(16,185,129,0.35)]'
                                : 'bg-slate-800/80 border-slate-700/80 text-slate-300 hover:text-white hover:border-emerald-400/60'
                        }`}
                        title={`Analyst Profile (${username})`}
                        aria-label="Analyst Profile"
                    >
                        <BotAvatar type={avatar} size={24} />
                    </Link>
                    <span className="w-2 h-2 rounded-full bg-[#10B981] animate-pulse" title="IDS Engine Online" />
                </div>
            </aside>

            {/* 2. CLICK-OUTSIDE BACKDROP WHEN DRAWER IS OPEN */}
            {isOpen && (
                <div
                    onClick={() => setIsOpen(false)}
                    className="fixed inset-0 z-30 bg-black/60 backdrop-blur-[2px] transition-opacity duration-300"
                />
            )}

            {/* 3. EXPANDABLE SLIDE-OVER DRAWER */}
            <nav
                className={`fixed top-0 left-11 z-40 h-screen w-80 sm:w-[340px] bg-[#0B0F19] border-r border-slate-800 shadow-2xl flex flex-col justify-between px-8 py-10 transition-transform duration-300 ease-out ${
                    isOpen ? 'translate-x-0' : '-translate-x-full pointer-events-none'
                }`}
            >
                {/* Uppercase Display Navigation Links */}
                <div className="space-y-4 mt-2">
                    {NAV_ITEMS.map((item, idx) => {
                        const isActive = location.pathname === item.path;
                        return (
                            <div
                                key={item.path}
                                style={{ transitionDelay: isOpen ? `${idx * 45}ms` : '0ms' }}
                                className={`transition-all duration-300 ${
                                    isOpen ? 'opacity-100 translate-x-0' : 'opacity-0 -translate-x-4'
                                }`}
                            >
                                <NavLink
                                    to={item.path}
                                    onClick={() => setIsOpen(false)}
                                    className="group inline-block"
                                >
                                    <div className="flex items-baseline gap-2.5">
                                        <span
                                            className={`text-2xl sm:text-[26px] font-bold tracking-tight uppercase transition-colors ${
                                                isActive
                                                    ? 'text-white'
                                                    : 'text-slate-300 group-hover:text-white'
                                            }`}
                                        >
                                            {item.label}
                                        </span>
                                        <span className="text-[10px] font-mono text-slate-500 group-hover:text-[#10B981] transition-colors">
                                            {item.tag}
                                        </span>
                                    </div>
                                    <BrushUnderline active={isActive} />
                                </NavLink>
                            </div>
                        );
                    })}
                </div>

                {/* Bottom Emblem, Engine Telemetry & Logout (Matches bottom-right emblem in video) */}
                <div className="border-t border-slate-800/80 pt-5 flex items-end justify-between">
                    <div>
                        <div className="flex items-center gap-2 text-xs font-mono text-[#10B981]">
                            <span className="w-2 h-2 rounded-full bg-[#10B981]" />
                            <span>ENGINE ONLINE</span>
                        </div>
                        <p className="text-[11px] font-mono text-slate-500 mt-1">
                            SOC INTRUSION DEFENSE
                        </p>
                        <button
                            onClick={handleLogout}
                            className="mt-3 text-xs font-mono text-slate-400 hover:text-[#EF4444] transition-colors cursor-pointer"
                        >
                            [→ Disconnect Session]
                        </button>
                    </div>

                    {/* Minimalist Sentinel Shield Emblem */}
                    <div className="w-12 h-12 rounded-xl bg-slate-900 border border-slate-800 flex items-center justify-center text-[#10B981]">
                        <svg className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                            <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z" />
                            <circle cx="12" cy="11" r="2.5" />
                        </svg>
                    </div>
                </div>
            </nav>

            {/* 4. MAIN WORKSPACE CONTENT (Offset by the 44px / pl-11 slim rail) */}
            <main className="flex-1 pl-11 min-h-screen relative">
                {/* Subtle Top Floating Analyst Pill */}
                <div className="fixed top-4 right-6 z-30 pointer-events-auto">
                    <Link
                        to="/profile"
                        className={`group flex items-center gap-2 pl-2 pr-3 py-1.5 rounded-full backdrop-blur-xl border transition-all duration-200 cursor-pointer text-xs font-mono select-none ${
                            location.pathname === '/profile'
                                ? 'bg-emerald-500/20 border-emerald-400/60 text-white shadow-[0_0_20px_rgba(16,185,129,0.35)]'
                                : 'bg-slate-900/80 hover:bg-slate-800/90 border-white/20 hover:border-emerald-400/50 text-slate-200 shadow-[0_4px_16px_rgba(0,0,0,0.4)]'
                        }`}
                        title="View Analyst Profile & Session"
                        aria-label="View Analyst Profile"
                    >
                        <BotAvatar type={avatar} size={24} />
                        <span className="font-medium tracking-tight">
                            {username}
                        </span>
                        <span className="relative flex items-center justify-center w-1.5 h-1.5">
                            <span className="absolute w-1.5 h-1.5 rounded-full bg-[#10B981] animate-ping opacity-75" />
                            <span className="relative w-1.5 h-1.5 rounded-full bg-[#10B981]" />
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-sky-400/15 border border-sky-300/30 text-[10px] text-sky-200 uppercase tracking-wider">
                            Tier 2
                        </span>
                    </Link>
                </div>

                <Outlet />
                <SecurityCopilot />
            </main>
        </div>
    );
};

export default SidebarLayout;
