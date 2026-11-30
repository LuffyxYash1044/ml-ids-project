import React, { useRef } from 'react';

const GlassCard = ({ children, className = '', hoverGlow = false }) => {
    const cardRef = useRef(null);

    const handleMouseMove = (e) => {
        if (!hoverGlow || !cardRef.current) return;
        const rect = cardRef.current.getBoundingClientRect();
        cardRef.current.style.setProperty('--mouse-x', `${e.clientX - rect.left}px`);
        cardRef.current.style.setProperty('--mouse-y', `${e.clientY - rect.top}px`);
    };

    return (
        <div
            ref={cardRef}
            onMouseMove={hoverGlow ? handleMouseMove : undefined}
            className={`relative rounded-[24px] bg-gradient-to-br from-white/[0.12] via-sky-200/[0.06] to-slate-950/60 backdrop-blur-xl border border-white/25 shadow-[0_16px_40px_rgba(0,0,0,0.45),inset_0_1px_1px_rgba(255,255,255,0.45)] transition-[border-color,box-shadow,background-color] duration-200 ${
                hoverGlow
                    ? 'group hover:border-white/55 hover:from-white/[0.16] hover:shadow-[0_20px_48px_rgba(56,189,248,0.2),inset_0_1px_1.5px_rgba(255,255,255,0.7)]'
                    : ''
            } ${className}`}
        >
            {/* GPU-composited radial spotlight driven by CSS variables (zero React re-renders) */}
            {hoverGlow && (
                <div
                    className="pointer-events-none absolute inset-0 rounded-[24px] opacity-0 group-hover:opacity-100 transition-opacity duration-300"
                    style={{
                        background:
                            'radial-gradient(300px circle at var(--mouse-x, 50%) var(--mouse-y, 50%), rgba(186, 230, 253, 0.18), transparent 75%)',
                    }}
                />
            )}

            {/* Overhead specular bevel highlight */}
            <div
                className={`pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white/60 to-transparent transition-opacity duration-300 ${
                    hoverGlow ? 'group-hover:via-white/95' : ''
                }`}
            />

            {children}
        </div>
    );
};

export default GlassCard;
