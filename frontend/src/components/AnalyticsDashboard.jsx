import React, { useMemo } from 'react';
import { 
    PieChart, Pie, Cell, Tooltip, Legend, 
    BarChart, Bar, XAxis, YAxis, CartesianGrid, ResponsiveContainer 
} from 'recharts';
import { PieChart as PieIcon, BarChart2 } from 'lucide-react';

const COLORS = ['#10b981', '#ef4444']; // Neon emerald for Normal, crimson red for Attack

const AnalyticsDashboard = ({ summary, predictions }) => {
    
    // 1. Prepare Data for the Class Distribution Donut Chart
    const distributionData = [
        { name: 'Normal', value: summary.normal },
        { name: 'Attack', value: summary.attacks }
    ];

    // 2. Prepare Data for the Confidence Histogram Bar Chart
    const histogramData = useMemo(() => {
        const bins = { '50-60%': 0, '60-70%': 0, '70-80%': 0, '80-90%': 0, '90-100%': 0 };
        
        predictions.forEach(p => {
            if (p.confidence < 60) bins['50-60%']++;
            else if (p.confidence < 70) bins['60-70%']++;
            else if (p.confidence < 80) bins['70-80%']++;
            else if (p.confidence < 90) bins['80-90%']++;
            else bins['90-100%']++;
        });

        return Object.keys(bins).map(key => ({
            range: key,
            count: bins[key]
        }));
    }, [predictions]);

    return (
        <div className="space-y-4 font-sans mt-6">
            <div className="flex items-center justify-between pb-3 border-b border-[#333]">
                <h3 className="font-heading font-bold text-lg text-white">
                    Analytics Dashboard
                </h3>
                <span className="text-xs font-mono text-slate-400">
                    Distribution & Model Confidence
                </span>
            </div>
            
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pt-2">
                
                {/* Class Distribution Donut Chart */}
                <div className="bg-[#1e1e1e] rounded-xl border border-[#333] p-5 shadow-lg">
                    <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                            <PieIcon className="w-4 h-4 text-emerald-400" />
                            <h4 className="font-heading font-semibold text-sm text-slate-200">
                                Traffic Classification
                            </h4>
                        </div>
                        <span className="text-[11px] font-mono text-slate-400">
                            Normal vs Attack
                        </span>
                    </div>

                    <div className="w-full h-[260px]">
                        <ResponsiveContainer width="100%" height={260}>
                            <PieChart>
                                <Pie
                                    data={distributionData}
                                    cx="50%"
                                    cy="50%"
                                    innerRadius={55}
                                    outerRadius={85}
                                    paddingAngle={4}
                                    dataKey="value"
                                    stroke="#121212"
                                    strokeWidth={3}
                                >
                                    {distributionData.map((entry, index) => (
                                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                                    ))}
                                </Pie>
                                <Tooltip 
                                    contentStyle={{ 
                                        backgroundColor: '#121212', 
                                        borderColor: '#333', 
                                        borderRadius: '12px', 
                                        color: '#fff', 
                                        fontFamily: 'JetBrains Mono', 
                                        fontSize: '12px',
                                        boxShadow: '0 10px 25px rgba(0,0,0,0.5)'
                                    }}
                                    itemStyle={{ color: '#fff' }}
                                />
                                <Legend 
                                    verticalAlign="bottom"
                                    formatter={(value) => <span className="text-xs font-mono text-slate-300 ml-1">{value}</span>}
                                />
                            </PieChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                {/* Confidence Scores Histogram */}
                <div className="bg-[#1e1e1e] rounded-xl border border-[#333] p-5 shadow-lg">
                    <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                            <BarChart2 className="w-4 h-4 text-cyan-400" />
                            <h4 className="font-heading font-semibold text-sm text-slate-200">
                                Confidence Histogram
                            </h4>
                        </div>
                        <span className="text-[11px] font-mono text-slate-400">
                            Model certainty bins
                        </span>
                    </div>

                    <div className="w-full h-[260px]">
                        <ResponsiveContainer width="100%" height={260}>
                            <BarChart data={histogramData} margin={{ top: 10, right: 15, left: -15, bottom: 0 }}>
                                <CartesianGrid stroke="#2a2a2a" strokeDasharray="3 3" vertical={false} />
                                <XAxis 
                                    dataKey="range" 
                                    stroke="#71717a" 
                                    tickLine={false}
                                    axisLine={{ stroke: '#333' }}
                                    tick={{ fill: '#a1a1aa', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                                />
                                <YAxis 
                                    stroke="#71717a" 
                                    tickLine={false}
                                    axisLine={{ stroke: '#333' }}
                                    tick={{ fill: '#a1a1aa', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                                />
                                <Tooltip 
                                    cursor={{ fill: 'rgba(255, 255, 255, 0.05)' }}
                                    contentStyle={{ 
                                        backgroundColor: '#121212', 
                                        borderColor: '#333', 
                                        borderRadius: '12px', 
                                        color: '#fff', 
                                        fontFamily: 'JetBrains Mono', 
                                        fontSize: '12px',
                                        boxShadow: '0 10px 25px rgba(0,0,0,0.5)'
                                    }}
                                />
                                <Bar 
                                    dataKey="count" 
                                    fill="#10b981" 
                                    radius={[6, 6, 0, 0]}
                                    name="Records" 
                                />
                            </BarChart>
                        </ResponsiveContainer>
                    </div>
                </div>

            </div>
        </div>
    );
};

export default AnalyticsDashboard;
