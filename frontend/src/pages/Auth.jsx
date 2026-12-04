import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Lock, Mail, Eye, EyeOff, User, Sparkles, ArrowRight } from 'lucide-react';
import api from '../services/api';

const Auth = () => {
    // Mode toggle: Login vs Sign Up
    const [isLogin, setIsLogin] = useState(true);
    
    // Form fields
    const [name, setName] = useState('');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [rememberMe, setRememberMe] = useState(false);
    const [error, setError] = useState(null);
    
    // Focus states for reactive character animations
    const [isEmailFocused, setIsEmailFocused] = useState(false);
    const [isPasswordFocused, setIsPasswordFocused] = useState(false);
    
    // Cursor tracking state for interactive eyes
    const [pupilOffset, setPupilOffset] = useState({ x: 0, y: 0 });
    const illustrationRef = useRef(null);
    
    const navigate = useNavigate();

    // Track mouse movement across window to calculate eye angle and shift
    useEffect(() => {
        const handleMouseMove = (e) => {
            // When password is focus-hidden, characters cover eyes or duck
            if (isPasswordFocused && !showPassword) return;

            if (!illustrationRef.current) return;
            const rect = illustrationRef.current.getBoundingClientRect();
            
            const centerX = rect.left + rect.width / 2;
            const centerY = rect.top + rect.height * 0.6;
            
            const dx = e.clientX - centerX;
            const dy = e.clientY - centerY;
            const dist = Math.sqrt(dx * dx + dy * dy);
            
            const maxTravel = 5;
            const angle = Math.atan2(dy, dx);
            const intensity = Math.min(dist / 350, 1);
            
            setPupilOffset({
                x: Math.cos(angle) * maxTravel * intensity,
                y: Math.sin(angle) * maxTravel * intensity,
            });
        };

        window.addEventListener('mousemove', handleMouseMove);
        return () => window.removeEventListener('mousemove', handleMouseMove);
    }, [isPasswordFocused, showPassword]);

    // Handle form submit with real API + demo fallback
    const handleSubmit = async (e) => {
        e.preventDefault();
        setError(null);

        try {
            if (isLogin) {
                const response = await api.post('/auth/login', { email, password });
                localStorage.setItem('jwt_token', response.data.token);
                if (response.data.user) {
                    localStorage.setItem('user', JSON.stringify(response.data.user));
                    localStorage.setItem('user_id', String(response.data.user.id));
                    if (response.data.user.avatar) {
                        localStorage.setItem('sentinel_avatar', response.data.user.avatar);
                        window.dispatchEvent(new Event('sentinel-avatar-updated'));
                    }
                }
                navigate('/dashboard');
            } else {
                await api.post('/auth/register', { email, password, username: name });
                setIsLogin(true);
                setError('Account created! Please sign in with your credentials.');
            }
        } catch (err) {
            setError(
                err.response?.data?.message ||
                err.response?.data?.error ||
                'Unable to reach authentication server. Please try again.'
            );
        }
    };

    // Calculate dynamic pupil transform
    const getPupilTransform = (factorX = 1, factorY = 1) => {
        if (isPasswordFocused && !showPassword) {
            return 'translate(0px, 0px)';
        }
        if (isEmailFocused) {
            return 'translate(4px, 3px)'; // look down toward email field
        }
        return `translate(${pupilOffset.x * factorX}px, ${pupilOffset.y * factorY}px)`;
    };

    return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-3 sm:p-6 lg:p-10 font-sans selection:bg-emerald-500/30 selection:text-emerald-300 relative overflow-hidden">
            
            {/* Background Ambient Cybersecurity Glows */}
            <div className="absolute top-1/4 -left-32 w-96 h-96 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
            <div className="absolute bottom-1/4 -right-32 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
            <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(16,185,129,0.03)_0%,transparent_70%)] pointer-events-none" />

            {/* Main Rounded Glassmorphism Card Modal */}
            <div className="w-full max-w-[1020px] bg-slate-900/60 backdrop-blur-xl rounded-[28px] sm:rounded-[36px] shadow-[0_0_60px_rgba(0,0,0,0.8)] overflow-hidden flex flex-col md:flex-row border border-slate-800/80 relative z-10">
                
                {/* LEFT SIDE - Interactive Character Illustration in Dark SOC Studio */}
                <div 
                    ref={illustrationRef}
                    className="w-full md:w-1/2 bg-slate-950/80 relative flex items-end justify-center min-h-[320px] sm:min-h-[420px] md:min-h-[580px] overflow-hidden select-none p-6 border-b md:border-b-0 md:border-r border-slate-800/80"
                >
                    {/* SOC Telemetry Label Badge */}
                    <div className="absolute top-6 left-6 flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900/80 border border-slate-800 shadow-md">
                        <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                        <span className="text-[10px] font-mono tracking-widest text-slate-300 uppercase">
                            AI SENTINEL AGENTS
                        </span>
                    </div>

                    <div className="relative w-full max-w-[360px] h-[320px] sm:h-[370px] flex items-end justify-center">
                        
                        {/* 1. Purple Rectangle Character (Center Back)
                            - Ducks down when typing password
                            - Peeks back up when showPassword is clicked */}
                        <div 
                            className={`absolute bottom-0 w-28 sm:w-32 h-64 bg-violet-600 border-[3px] border-slate-950 rounded-t-2xl transition-all duration-500 cubic-bezier(0.34, 1.56, 0.64, 1) flex flex-col items-center pt-7 z-10 shadow-lg ${
                                isPasswordFocused 
                                    ? showPassword 
                                        ? 'translate-y-12' // Peeking up when password revealed!
                                        : 'translate-y-32 scale-95' // Hidden behind characters
                                    : 'translate-y-0'
                            }`}
                        >
                            {/* Eyes */}
                            <div className="flex gap-4 relative">
                                <div className="w-3.5 h-3.5 bg-white rounded-full flex items-center justify-center overflow-hidden border border-slate-900/20 shadow-inner">
                                    <div 
                                        className="w-1.5 h-1.5 bg-slate-950 rounded-full transition-transform duration-75"
                                        style={{ transform: getPupilTransform(1.2, 1.2) }}
                                    />
                                </div>
                                <div className="w-3.5 h-3.5 bg-white rounded-full flex items-center justify-center overflow-hidden border border-slate-900/20 shadow-inner">
                                    <div 
                                        className="w-1.5 h-1.5 bg-slate-950 rounded-full transition-transform duration-75"
                                        style={{ transform: getPupilTransform(1.2, 1.2) }}
                                    />
                                </div>
                            </div>
                            
                            {/* Nose/mouth line between eyes */}
                            <div className="w-1.5 h-6 bg-slate-950 rounded-full mt-2" />
                        </div>

                        {/* 2. Dark Slate Character (Center Right) */}
                        <div className="absolute bottom-0 right-10 sm:right-12 w-20 sm:w-24 h-48 sm:h-52 bg-slate-900 border-[3px] border-slate-800 rounded-t-2xl z-20 flex justify-end pr-2.5 pt-7 shadow-lg">
                            <div className="flex gap-1">
                                <div className="w-3.5 h-3.5 bg-white rounded-full flex items-center justify-center overflow-hidden">
                                    <div 
                                        className="w-1.5 h-1.5 bg-slate-950 rounded-full transition-transform duration-75"
                                        style={{ transform: getPupilTransform(0.9, 0.9) }}
                                    />
                                </div>
                                <div className="w-3.5 h-3.5 bg-white rounded-full flex items-center justify-center overflow-hidden">
                                    <div 
                                        className="w-1.5 h-1.5 bg-slate-950 rounded-full transition-transform duration-75"
                                        style={{ transform: getPupilTransform(0.9, 0.9) }}
                                    />
                                </div>
                            </div>
                        </div>

                        {/* 3. Yellow / Amber Character (Far Right) */}
                        <div className="absolute bottom-0 right-0 w-20 sm:w-24 h-32 sm:h-36 bg-amber-400 border-[3px] border-slate-950 rounded-t-full z-15 shadow-md">
                            {/* Eye */}
                            <div 
                                className="w-2.5 h-2.5 bg-slate-950 rounded-full absolute top-7 left-6 sm:left-7 transition-transform duration-75"
                                style={{ transform: getPupilTransform(0.8, 0.8) }}
                            />
                            {/* Beak / Mouth bar extending right */}
                            <div className="w-10 h-1.5 bg-slate-950 rounded-full absolute top-13 right-[-14px]" />
                        </div>

                        {/* 4. Orange Half-circle Character (Front Left) */}
                        <div className="absolute bottom-0 left-1 sm:left-2 w-44 sm:w-50 h-24 sm:h-28 bg-orange-500 rounded-t-full border-[3px] border-slate-950 flex flex-col items-center justify-center pt-6 sm:pt-8 z-30 shadow-xl">
                            {/* Eyes */}
                            <div className="flex gap-6 sm:gap-7">
                                <div 
                                    className={`w-3 h-3 bg-slate-950 rounded-full transition-transform duration-150 ${
                                        isPasswordFocused && !showPassword ? '-translate-y-1.5' : ''
                                    }`}
                                    style={{
                                        transform: (!isPasswordFocused || showPassword) 
                                            ? getPupilTransform(1, 1) 
                                            : 'translate(0px, -4px)' // Looking up nervously
                                    }}
                                />
                                <div 
                                    className={`w-3 h-3 bg-slate-950 rounded-full transition-transform duration-150 ${
                                        isPasswordFocused && !showPassword ? '-translate-y-1.5' : ''
                                    }`}
                                    style={{
                                        transform: (!isPasswordFocused || showPassword) 
                                            ? getPupilTransform(1, 1) 
                                            : 'translate(0px, -4px)' // Looking up nervously
                                    }}
                                />
                            </div>

                            {/* Mouth: smile normally, worried frown when password is being entered */}
                            <div className="mt-2 transition-all duration-300">
                                {isPasswordFocused && !showPassword ? (
                                    <div className="w-5 h-2.5 border-t-[3px] border-slate-950 rounded-t-full mt-1" />
                                ) : (
                                    <div className="w-5 h-2.5 border-b-[3px] border-slate-950 rounded-b-full" />
                                )}
                            </div>
                        </div>

                    </div>
                </div>

                {/* RIGHT SIDE - Authentication Form matching SentinelIDS Theme */}
                <div className="w-full md:w-1/2 flex items-center justify-center p-6 sm:p-10 lg:p-14 bg-slate-900/50 backdrop-blur-md">
                    <div className="w-full max-w-sm space-y-6">
                        
                        {/* Sentinel Brand Header */}
                        <div className="flex flex-col items-center text-center">
                            <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.25)] mb-3">
                                <Shield className="w-6 h-6" />
                            </div>
                            <h1 className="font-heading font-bold text-2xl tracking-wider text-white flex items-center gap-1.5">
                                SENTINEL<span className="text-emerald-400">.AI</span>
                            </h1>
                            <p className="text-xs text-slate-400 font-mono tracking-widest mt-0.5 uppercase">
                                SOC Intrusion Defense Deck
                            </p>
                        </div>

                        {/* Title & Subtitle */}
                        <div className="text-center pt-2">
                            <h2 className="text-xl font-heading font-bold text-white tracking-tight">
                                {isLogin ? 'Analyst Authentication' : 'Create SOC Account'}
                            </h2>
                            <p className="text-xs text-slate-400 font-mono mt-1">
                                {isLogin ? 'Enter your credentials to enter the workspace' : 'Join the Sentinel defense network'}
                            </p>
                        </div>

                        {error && (
                            <div className="text-xs text-rose-400 font-mono bg-rose-500/10 p-3 rounded-xl border border-rose-500/20 text-center">
                                {error}
                            </div>
                        )}

                        <form className="mt-6 space-y-4" onSubmit={handleSubmit}>
                            
                            {/* Full Name field (Sign Up mode only) */}
                            {!isLogin && (
                                <div>
                                    <label className="block text-xs font-mono text-slate-400 uppercase tracking-wider mb-1.5 flex items-center gap-1.5">
                                        <User className="w-3.5 h-3.5 text-slate-500" />
                                        <span>Analyst Name</span>
                                    </label>
                                    <input
                                        type="text"
                                        value={name}
                                        onChange={(e) => setName(e.target.value)}
                                        className="w-full px-4 py-3 rounded-xl bg-slate-950/70 border border-slate-800 text-slate-100 font-mono text-sm placeholder:text-slate-600 focus:border-emerald-500/60 focus:ring-1 focus:ring-emerald-500/30 outline-none transition-all duration-200"
                                        placeholder="Peter"
                                        required={!isLogin}
                                    />
                                </div>
                            )}

                            {/* Email Input */}
                            <div>
                                <label className={`block text-xs font-mono uppercase tracking-wider mb-1.5 transition-colors flex items-center gap-1.5 ${
                                    isEmailFocused ? 'text-emerald-400' : 'text-slate-400'
                                }`}>
                                    <Mail className="w-3.5 h-3.5 text-slate-500" />
                                    <span>Analyst Email</span>
                                </label>
                                <input
                                    type="email"
                                    value={email}
                                    onChange={(e) => setEmail(e.target.value)}
                                    onFocus={() => setIsEmailFocused(true)}
                                    onBlur={() => setIsEmailFocused(false)}
                                    className={`w-full px-4 py-3 rounded-xl bg-slate-950/70 border text-slate-100 font-mono text-sm placeholder:text-slate-600 outline-none transition-all duration-200 ${
                                        isEmailFocused 
                                            ? 'border-emerald-500/60 ring-2 ring-emerald-500/20 shadow-[0_0_15px_rgba(16,185,129,0.15)]' 
                                            : 'border-slate-800 hover:border-slate-700'
                                    }`}
                                    placeholder="anna@gmail.com"
                                    required
                                />
                            </div>

                            {/* Password Input (Triggers Character Animation) */}
                            <div className="relative">
                                <label className={`block text-xs font-mono uppercase tracking-wider mb-1.5 transition-colors flex items-center gap-1.5 ${
                                    isPasswordFocused ? 'text-rose-400' : 'text-slate-400'
                                }`}>
                                    <Lock className="w-3.5 h-3.5 text-slate-500" />
                                    <span>Security Key / Password</span>
                                </label>
                                <input
                                    type={showPassword ? "text" : "password"}
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    onFocus={() => setIsPasswordFocused(true)}
                                    onBlur={() => setIsPasswordFocused(false)}
                                    className={`w-full px-4 py-3 rounded-xl bg-slate-950/70 border text-slate-100 font-mono text-sm placeholder:text-slate-600 outline-none transition-all duration-200 pr-11 ${
                                        isPasswordFocused 
                                            ? 'border-rose-500/60 ring-2 ring-rose-500/20 shadow-[0_0_15px_rgba(244,63,94,0.15)]' 
                                            : 'border-slate-800 hover:border-slate-700'
                                    }`}
                                    placeholder="••••••••"
                                    required
                                />
                                <button 
                                    type="button"
                                    onClick={() => setShowPassword(!showPassword)}
                                    className="absolute right-3 top-9 text-slate-500 hover:text-slate-300 cursor-pointer transition-colors p-1"
                                    tabIndex={-1}
                                    aria-label={showPassword ? "Hide password" : "Show password"}
                                >
                                    {showPassword ? (
                                        <EyeOff className="w-4 h-4 text-rose-400" />
                                    ) : (
                                        <Eye className="w-4 h-4 text-slate-400" />
                                    )}
                                </button>
                            </div>

                            {/* Remember Me & Forgot Password (Login mode) */}
                            {isLogin && (
                                <div className="flex items-center justify-between pt-1">
                                    <label className="flex items-center cursor-pointer select-none">
                                        <input
                                            id="remember-me"
                                            type="checkbox"
                                            checked={rememberMe}
                                            onChange={(e) => setRememberMe(e.target.checked)}
                                            className="h-4 w-4 bg-slate-950 border-slate-700 rounded cursor-pointer accent-emerald-500 focus:ring-emerald-500/20"
                                        />
                                        <span className="ml-2 text-xs font-mono text-slate-400">
                                            Remember session
                                        </span>
                                    </label>
                                    <a href="#" className="text-xs font-mono text-slate-500 hover:text-emerald-400 transition-colors">
                                        Forgot key?
                                    </a>
                                </div>
                            )}

                            {/* Submit Button */}
                            <div className="space-y-3 pt-3">
                                <button
                                    type="submit"
                                    className="w-full flex items-center justify-center gap-2 py-3.5 px-4 rounded-xl font-heading font-semibold text-sm text-slate-950 bg-emerald-500 hover:bg-emerald-400 transition-all duration-200 shadow-[0_0_20px_rgba(16,185,129,0.3)] hover:shadow-[0_0_25px_rgba(16,185,129,0.4)] cursor-pointer active:scale-[0.99]"
                                >
                                    <span>{isLogin ? 'Log In' : 'Sign Up'}</span>
                                    <ArrowRight className="w-4 h-4" />
                                </button>
                            </div>
                        </form>

                        {/* Toggle between Login and Sign up */}
                        <p className="mt-6 text-center text-xs text-slate-400 font-mono">
                            {isLogin ? "Need access credentials? " : "Already registered? "}
                            <button 
                                onClick={() => setIsLogin(!isLogin)}
                                className="font-semibold text-emerald-400 hover:underline cursor-pointer ml-1"
                            >
                                {isLogin ? 'Sign Up' : 'Log In'}
                            </button>
                        </p>
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Auth;
