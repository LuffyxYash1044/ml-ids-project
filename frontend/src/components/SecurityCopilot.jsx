import React, { useState, useRef, useEffect } from 'react';
import { BotAvatar } from 'bot-avatars';
import ReactMarkdown from 'react-markdown';
import api from '../services/api';

const QUICK_PROMPTS = [
    "Inspect the top suspicious packets from my latest scan",
    "Why were those rows flagged based on flags and bytes?",
    "Summarize threats across my recent uploads",
    "Give firewall rules to block the dominant attack type"
];

const SecurityCopilot = () => {
    const [isOpen, setIsOpen] = useState(false);
    const [input, setInput] = useState('');
    const [loading, setLoading] = useState(false);
    const [messages, setMessages] = useState([
        {
            role: 'assistant',
            text: 'SentinelAI Copilot online. Indexed SQLite telemetry and NSL-KDD playbooks are ready—ask anything about your network logs.'
        }
    ]);

    const messagesEndRef = useRef(null);

    useEffect(() => {
        if (typeof messagesEndRef.current?.scrollIntoView === 'function') {
            messagesEndRef.current.scrollIntoView({ behavior: 'smooth' });
        }
    }, [messages, isOpen, loading]);

    const sendMessage = async (textToSend) => {
        const query = textToSend || input;
        if (!query.trim() || loading) return;

        const updatedMessages = [...messages, { role: 'user', text: query }];
        setMessages(updatedMessages);
        setInput('');
        setLoading(true);

        try {
            const response = await api.post('/copilot/chat', { message: query });
            setMessages([...updatedMessages, { role: 'assistant', text: response.data.reply }]);
        } catch (err) {
            setMessages([
                ...updatedMessages,
                { role: 'assistant', text: '⚠️ Connection error: Unable to reach the RAG inference engine.' }
            ]);
        } finally {
            setLoading(false);
        }
    };

    const handleFormSubmit = (e) => {
        e.preventDefault();
        sendMessage();
    };

    return (
        <>
            {/* Floating Action Button: Frosted Liquid Glass Capsule with Old Chatbot Flower Icon */}
            {!isOpen && (
                <button
                    onClick={() => setIsOpen(true)}
                    className="fixed bottom-6 right-6 z-50 flex items-center gap-3 pl-2.5 pr-5 py-2 rounded-full bg-gradient-to-b from-white/[0.14] via-[#1c2438]/85 to-[#0e1422]/95 backdrop-blur-2xl backdrop-saturate-150 border border-white/30 hover:border-white/50 shadow-[0_12px_36px_rgba(0,0,0,0.55),inset_0_1px_1.5px_rgba(255,255,255,0.45)] hover:shadow-[0_16px_48px_rgba(0,0,0,0.7),inset_0_1px_2px_rgba(255,255,255,0.65)] transition-all duration-300 hover:scale-105 active:scale-95 cursor-pointer group select-none"
                    title="Ask SentinelAI Copilot"
                    aria-label="Ask SentinelAI"
                >
                    {/* Old Chatbot Icon: Flower Avatar with soft emerald glow */}
                    <div className="relative w-8 h-8 rounded-full bg-[#0B0F19]/80 border border-emerald-500/40 flex items-center justify-center overflow-hidden shrink-0 shadow-[0_0_12px_rgba(16,185,129,0.35)] group-hover:border-emerald-400">
                        <BotAvatar type="flower" state="working" size={28} />
                    </div>

                    {/* Crisp Bold Label */}
                    <span className="text-white font-semibold text-[15px] sm:text-base tracking-normal drop-shadow-sm">
                        Ask SentinelAI
                    </span>

                    {/* Soft Status Indicator Ping Dot */}
                    <span className="relative flex items-center justify-center w-2 h-2 shrink-0 ml-0.5">
                        <span className="absolute w-2 h-2 rounded-full bg-[#10B981] animate-ping opacity-75" />
                        <span className="relative w-2 h-2 rounded-full bg-[#10B981]" />
                    </span>
                </button>
            )}

            {/* Slide-Over Glassmorphism Chat Drawer */}
            {isOpen && (
                <div className="fixed bottom-6 right-6 z-50 w-96 sm:w-[440px] h-[600px] flex flex-col rounded-[28px] bg-gradient-to-b from-sky-100/15 via-[#0B0F19]/90 to-[#070A10]/95 backdrop-blur-2xl backdrop-saturate-150 border border-white/25 shadow-[0_24px_60px_rgba(0,0,0,0.7),inset_0_1px_1.5px_rgba(255,255,255,0.4)] overflow-hidden font-sans">
                    
                    {/* Header with Flower Avatar */}
                    <div className="flex items-center justify-between px-5 py-3.5 bg-white/10 border-b border-white/15 backdrop-blur-md">
                        <div className="flex items-center gap-3">
                            <div className="w-11 h-11 flex items-center justify-center rounded-2xl bg-[#0B0F19]/90 border border-emerald-500/40 overflow-hidden shrink-0 shadow-[0_0_12px_rgba(16,185,129,0.25)] p-1">
                                <BotAvatar type="flower" state={loading ? "working" : "default"} size={42} />
                            </div>
                            <div>
                                <h3 className="text-sm font-bold text-white tracking-wide flex items-center gap-1.5">
                                    SENTINEL<span className="text-[#10B981]">.AI</span> COPILOT
                                </h3>
                                <p className="text-[11px] font-mono text-sky-200/80">
                                    {loading ? '● Processing Query...' : 'RAG • SQLite Telemetry Grounded'}
                                </p>
                            </div>
                        </div>
                        <button
                            onClick={() => setIsOpen(false)}
                            aria-label="Close Copilot"
                            className="w-8 h-8 rounded-full bg-white/10 hover:bg-white/20 border border-white/20 text-white/90 flex items-center justify-center text-xs transition-colors cursor-pointer"
                        >
                            ✕
                        </button>
                    </div>

                    {/* Message Feed */}
                    <div className="flex-1 p-4 overflow-y-auto space-y-3.5">
                        {messages.length === 1 && (
                            <div className="flex flex-col items-center justify-center py-4 text-center border border-dashed border-emerald-500/25 rounded-2xl bg-white/5 my-2 backdrop-blur-sm">
                                <div className="w-18 h-18 flex items-center justify-center overflow-hidden mb-2 p-1">
                                    <BotAvatar type="flower" state="working" size={68} />
                                </div>
                                <p className="text-xs text-emerald-400 font-mono font-semibold">Tier-3 SOC Intelligence Matrix Ready</p>
                                <p className="text-[11px] text-slate-400 font-mono mt-0.5">Real-time NSL-KDD reasoning & automated mitigation</p>
                            </div>
                        )}

                        {messages.map((msg, idx) => (
                            <div
                                key={idx}
                                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
                            >
                                <div
                                    className={`max-w-[85%] px-4 py-3 rounded-2xl text-sm leading-relaxed backdrop-blur-md ${
                                        msg.role === 'user'
                                            ? 'bg-emerald-500 text-slate-950 font-medium rounded-br-sm shadow-[0_4px_16px_rgba(16,185,129,0.3)] whitespace-pre-line'
                                            : 'bg-white/10 text-white/95 border border-white/20 shadow-[inset_0_1px_1px_rgba(255,255,255,0.25)] rounded-bl-sm'
                                    }`}
                                >
                                    {msg.role === 'user' ? (
                                        msg.text
                                    ) : (
                                        <div className="space-y-2 text-xs sm:text-sm">
                                            <ReactMarkdown
                                                components={{
                                                    h1: ({ node, ...props }) => <h1 className="text-sm sm:text-base font-bold text-white mt-2 mb-1" {...props} />,
                                                    h2: ({ node, ...props }) => <h2 className="text-xs sm:text-sm font-bold text-emerald-400 mt-2 mb-1" {...props} />,
                                                    h3: ({ node, ...props }) => <h3 className="text-xs sm:text-sm font-semibold text-emerald-300 mt-2 mb-1 border-b border-white/15 pb-1" {...props} />,
                                                    h4: ({ node, ...props }) => <h4 className="text-xs font-semibold text-slate-200 mt-1 mb-0.5" {...props} />,
                                                    p: ({ node, ...props }) => <p className="mb-1.5 last:mb-0 leading-relaxed text-slate-100" {...props} />,
                                                    ul: ({ node, ...props }) => <ul className="list-disc list-outside pl-4 space-y-1 mb-1.5 text-slate-200" {...props} />,
                                                    ol: ({ node, ...props }) => <ol className="list-decimal list-outside pl-4 space-y-1 mb-1.5 text-slate-200" {...props} />,
                                                    li: ({ node, ...props }) => <li className="leading-relaxed" {...props} />,
                                                    strong: ({ node, ...props }) => <strong className="font-semibold text-emerald-400" {...props} />,
                                                    code: ({ node, inline, ...props }) => (
                                                        <code className="bg-slate-950/80 text-emerald-300 px-1.5 py-0.5 rounded font-mono text-[11px] border border-white/15 inline-block" {...props} />
                                                    ),
                                                    hr: ({ node, ...props }) => <hr className="my-2 border-white/15" {...props} />,
                                                }}
                                            >
                                                {msg.text}
                                            </ReactMarkdown>
                                        </div>
                                    )}
                                </div>
                            </div>
                        ))}

                        {/* Animated Thinking & Reasoning Indicator */}
                        {loading && (
                            <div className="flex items-start gap-3">
                                <div className="w-9 h-9 rounded-xl overflow-hidden shrink-0 flex items-center justify-center bg-[#0B0F19] border border-emerald-500/40 p-0.5 shadow-[0_0_12px_rgba(16,185,129,0.3)]">
                                    <BotAvatar type="flower" state="working" size={32} />
                                </div>
                                <div className="px-4 py-3 rounded-2xl rounded-bl-none bg-white/10 border border-emerald-500/30 text-xs text-slate-100 shadow-[0_0_20px_rgba(16,185,129,0.15)] flex flex-col gap-1.5 backdrop-blur-md">
                                    <div className="flex items-center gap-2">
                                        <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                                        <span className="font-mono text-[11px] font-bold text-emerald-400 uppercase tracking-wider">
                                            SentinelAI is Thinking
                                        </span>
                                    </div>
                                    <p className="font-mono text-[11px] text-sky-200/90">
                                        Querying SQLite telemetry, packet flags & synthesizing threat playbooks...
                                    </p>
                                    <div className="flex items-center gap-1.5 mt-0.5">
                                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-bounce" style={{ animationDelay: '0ms' }} />
                                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-bounce" style={{ animationDelay: '150ms' }} />
                                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-bounce" style={{ animationDelay: '300ms' }} />
                                    </div>
                                </div>
                            </div>
                        )}
                        <div ref={messagesEndRef} />
                    </div>

                    {/* Quick Prompt Pills */}
                    <div className="px-4 py-2.5 bg-white/5 border-t border-white/15 flex gap-2 overflow-x-auto no-scrollbar">
                        {QUICK_PROMPTS.map((prompt, index) => (
                            <button
                                key={index}
                                onClick={() => sendMessage(prompt)}
                                disabled={loading}
                                className="shrink-0 text-xs font-mono px-3.5 py-1.5 rounded-full bg-white/10 hover:bg-white/20 text-slate-200 border border-white/20 hover:border-emerald-500/40 transition-all cursor-pointer whitespace-nowrap"
                            >
                                {prompt}
                            </button>
                        ))}
                    </div>

                    {/* Input Bar */}
                    <form onSubmit={handleFormSubmit} className="p-3.5 bg-white/10 border-t border-white/20 flex gap-2">
                        <input
                            type="text"
                            value={input}
                            onChange={(e) => setInput(e.target.value)}
                            placeholder="Ask about threats, logs, or mitigations..."
                            className="flex-1 bg-white/15 text-white placeholder-slate-400 text-sm px-4 py-2.5 rounded-full border border-white/25 focus:border-emerald-400 focus:bg-white/20 focus:outline-none transition-all font-sans"
                        />
                        <button
                            type="submit"
                            disabled={loading || !input.trim()}
                            className="px-5 py-2.5 rounded-full bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-bold text-sm shadow-[0_0_15px_rgba(16,185,129,0.4)] transition-all cursor-pointer"
                        >
                            Send
                        </button>
                    </form>
                </div>
            )}
        </>
    );
};

export default SecurityCopilot;
