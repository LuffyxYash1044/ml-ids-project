import { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { WanderingEyes } from '@/components/ui/wandering-eyes';
import Auth from './pages/Auth';
import Dashboard from './pages/Dashboard';
import Workspace from './pages/Workspace';
import LiveMonitor from './pages/LiveMonitor';
import ModelInsights from './pages/ModelInsights';
import History from './pages/History';
import SoarCenter from './pages/SoarCenter';
import Profile from './pages/Profile';
import SidebarLayout from './components/SidebarLayout';

const ProtectedRoute = ({ children }) => {
    const token = localStorage.getItem('jwt_token');
    if (!token || token === 'mock_token_for_demo') {
        localStorage.removeItem('jwt_token');
        return <Navigate to="/login" replace />;
    }
    return children;
};

// Full-screen splash with WanderingEyes that fades out after 10 seconds
const SplashScreen = ({ onFinish }) => {
    const [fading, setFading] = useState(false);

    useEffect(() => {
        // Start fade-out at 9 seconds, then unmount at 10 seconds
        const fadeTimer = setTimeout(() => setFading(true), 9000);
        const doneTimer = setTimeout(() => onFinish(), 10000);
        return () => {
            clearTimeout(fadeTimer);
            clearTimeout(doneTimer);
        };
    }, [onFinish]);

    return (
        <div
            onClick={onFinish}
            className={`fixed inset-0 z-[9999] flex flex-col items-center justify-center bg-slate-950 transition-opacity duration-1000 cursor-pointer ${
                fading ? 'opacity-0 pointer-events-none' : 'opacity-100'
            }`}
        >
            {/* Subtle radial glow behind the eyes */}
            <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,rgba(16,185,129,0.06)_0%,transparent_70%)]" />

            <div className="relative flex flex-col items-center gap-8">
                {/* Animated Wandering Eyes */}
                <WanderingEyes className="h-20 w-[180px] text-emerald-400" />

                {/* Brand name below the eyes */}
                <div className="flex flex-col items-center gap-2">
                    <h1 className="font-heading text-2xl font-bold tracking-widest text-white">
                        SENTINEL<span className="text-emerald-400">.AI</span>
                    </h1>
                    <p className="font-mono text-xs tracking-[0.3em] text-slate-500 uppercase">
                        Intrusion Detection System
                    </p>
                </div>

                {/* Minimal loading bar */}
                <div className="w-48 h-[2px] bg-slate-800 rounded-full overflow-hidden mt-2">
                    <div
                        className="h-full bg-gradient-to-r from-emerald-500 to-emerald-400 rounded-full"
                        style={{
                            animation: 'splash-progress 9s ease-in-out forwards',
                        }}
                    />
                </div>
                <p className="font-mono text-[10px] text-slate-600 tracking-wider animate-pulse">
                    INITIALIZING NEURAL DEFENSE MATRIX...
                </p>
            </div>

            {/* Keyframe for the progress bar */}
            <style>{`
                @keyframes splash-progress {
                    0%   { width: 0%; }
                    20%  { width: 15%; }
                    50%  { width: 45%; }
                    80%  { width: 80%; }
                    100% { width: 100%; }
                }
            `}</style>
        </div>
    );
};

function App() {
    const [showSplash, setShowSplash] = useState(true);

    const handleSplashFinish = () => {
        setShowSplash(false);
    };

    return (
        <>
            {showSplash && <SplashScreen onFinish={handleSplashFinish} />}

            <Router>
                <Routes>
                    {/* Auth Route */}
                    <Route path="/login" element={<Auth />} />

                    {/* Default route redirects straight into the dashboard (or login if unauthenticated) */}
                    <Route path="/" element={<Navigate to="/dashboard" replace />} />

                    {/* Secure Command Center Routes wrapped in SidebarLayout */}
                    <Route element={<ProtectedRoute><SidebarLayout /></ProtectedRoute>}>
                        <Route path="/dashboard" element={<Dashboard />} />
                        <Route path="/workspace" element={<Workspace />} />
                        <Route path="/live" element={<LiveMonitor />} />
                        <Route path="/live-monitor" element={<Navigate to="/live" replace />} />
                        <Route path="/insights" element={<ModelInsights />} />
                        <Route path="/history" element={<History />} />
                        <Route path="/soar" element={<SoarCenter />} />
                        <Route path="/profile" element={<Profile />} />
                    </Route>

                    {/* Catch-all redirect */}
                    <Route path="*" element={<Navigate to="/dashboard" replace />} />
                </Routes>
            </Router>
        </>
    );
}

export default App;
