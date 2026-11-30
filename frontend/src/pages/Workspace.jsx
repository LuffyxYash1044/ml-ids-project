import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import GlassCard from '../components/GlassCard';
import ResultsTable from '../components/ResultsTable';
import api from '../services/api';

const Workspace = () => {
    const [file, setFile] = useState(null);
    const [isDragging, setIsDragging] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [analysisData, setAnalysisData] = useState(null);

    const handleFileSelect = (selectedFile) => {
        if (!selectedFile) return;
        if (!selectedFile.name.toLowerCase().endsWith('.csv')) {
            setError('Invalid format. Please upload an NSL-KDD formatted .csv file.');
            return;
        }
        setError('');
        setFile(selectedFile);
    };

    const handleDrop = (e) => {
        e.preventDefault();
        setIsDragging(false);
        const droppedFile = e.dataTransfer.files?.[0];
        handleFileSelect(droppedFile);
    };

    const handleRunAnalysis = async (e) => {
        e.preventDefault();
        if (!file || loading) return;

        setLoading(true);
        setError('');

        const formData = new FormData();
        formData.append('file', file);

        try {
            const res = await api.post('/predict', formData, {
                headers: { 'Content-Type': 'multipart/form-data' },
            });
            setAnalysisData(res.data);
        } catch (err) {
            setError(
                err.response?.data?.error ||
                'Analysis failed. Ensure the CSV matches the 41-feature NSL-KDD schema.'
            );
        } finally {
            setLoading(false);
        }
    };

    // Normalize summary counts across API response shapes
    const resultsList = analysisData?.results || analysisData?.predictions || [];
    const totalRecords = analysisData?.total_records ?? resultsList.length;
    const normalCount =
        analysisData?.normal_count ??
        resultsList.filter((r) => String(r.prediction).toLowerCase() === 'normal').length;
    const attackCount =
        analysisData?.attack_count ?? totalRecords - normalCount;
    const autoMitigated = analysisData?.auto_mitigated_count ?? 0;

    const normalPct = totalRecords > 0 ? ((normalCount / totalRecords) * 100).toFixed(1) : 0;
    const attackPct = totalRecords > 0 ? ((attackCount / totalRecords) * 100).toFixed(1) : 0;

    return (
        <div className="relative min-h-screen bg-[#0B0F19] text-slate-100 p-6 lg:p-8 overflow-hidden font-sans">
            
            {/* Ambient Light Orbs for Glass Refraction */}
            <div className="pointer-events-none fixed inset-0 overflow-hidden">
                <div className="absolute -top-24 right-1/4 w-[460px] h-[460px] rounded-full bg-sky-400/15 blur-[130px]" />
                <div className="absolute top-1/2 left-10 w-[420px] h-[420px] rounded-full bg-emerald-400/12 blur-[130px]" />
                <div className="absolute -bottom-24 right-16 w-[480px] h-[480px] rounded-full bg-indigo-500/15 blur-[140px]" />
            </div>

            <div className="relative z-10 max-w-7xl mx-auto space-y-7">
                
                {/* Top Frosted Header */}
                <GlassCard className="p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                    <div>
                        <div className="flex items-center gap-2.5">
                            <span className="w-2.5 h-2.5 rounded-full bg-[#10B981] shadow-[0_0_10px_#10B981]" />
                            <h1 className="text-2xl font-bold tracking-tight text-white">
                                IDS Traffic Analysis Workspace
                            </h1>
                        </div>
                        <p className="text-sm text-sky-100/75 mt-1">
                            Batch-inspect NSL-KDD network telemetry (up to 10,000 rows) with Random Forest & SOAR auto-containment
                        </p>
                    </div>

                    <div className="flex items-center gap-2.5">
                        <Link
                            to="/live"
                            className="px-4 py-2 rounded-full bg-white/12 hover:bg-white/22 border border-white/25 text-xs font-mono text-white transition-all"
                        >
                            Live Monitor
                        </Link>
                        <Link
                            to="/soar"
                            className="px-4 py-2 rounded-full bg-white/12 hover:bg-white/22 border border-white/25 text-xs font-mono text-sky-200 transition-all"
                        >
                            SOAR Rules
                        </Link>
                        <Link
                            to="/history"
                            className="px-4 py-2 rounded-full bg-white/12 hover:bg-white/22 border border-white/25 text-xs font-mono text-white transition-all"
                        >
                            Scan History
                        </Link>
                    </div>
                </GlassCard>

                {/* Frosted CSV Upload Dropzone */}
                <GlassCard className="p-6 lg:p-8">
                    <form onSubmit={handleRunAnalysis} className="space-y-5">
                        <div
                            onDragOver={(e) => {
                                e.preventDefault();
                                setIsDragging(true);
                            }}
                            onDragLeave={() => setIsDragging(false)}
                            onDrop={handleDrop}
                            className={`relative rounded-[20px] border-2 border-dashed p-8 text-center transition-all duration-300 ${
                                isDragging
                                    ? 'border-sky-300 bg-sky-300/15 scale-[1.005]'
                                    : 'border-white/25 bg-white/[0.04] hover:border-white/45 hover:bg-white/[0.07]'
                            }`}
                        >
                            <input
                                id="csv-upload"
                                type="file"
                                accept=".csv"
                                onChange={(e) => handleFileSelect(e.target.files?.[0])}
                                className="hidden"
                            />

                            <label htmlFor="csv-upload" className="cursor-pointer flex flex-col items-center">
                                <div className="w-12 h-12 rounded-2xl bg-sky-300/15 border border-white/30 flex items-center justify-center text-sky-200 mb-3 shadow-[inset_0_1px_1px_rgba(255,255,255,0.5)]">
                                    <svg className="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                        <polyline points="17 8 12 3 7 8" />
                                        <line x1="12" y1="3" x2="12" y2="15" />
                                    </svg>
                                </div>

                                {file ? (
                                    <div>
                                        <p className="text-sm font-semibold text-white">{file.name}</p>
                                        <p className="text-xs font-mono text-sky-200/75 mt-1">
                                            {(file.size / 1024).toFixed(1)} KB • Ready for Random Forest inference
                                        </p>
                                    </div>
                                ) : (
                                    <div>
                                        <p className="text-sm font-medium text-white">
                                            Drop your NSL-KDD <span className="text-sky-300 font-mono">.csv</span> file here, or{' '}
                                            <span className="underline text-sky-300">browse device</span>
                                        </p>
                                        <p className="text-xs font-mono text-sky-100/60 mt-1.5">
                                            Supports up to 10,000 packet records per batch scan
                                        </p>
                                    </div>
                                )}
                            </label>
                        </div>

                        {error && (
                            <div className="px-4 py-3 rounded-2xl bg-red-500/15 border border-red-400/35 text-xs font-mono text-red-200">
                                {error}
                            </div>
                        )}

                        <div className="flex items-center justify-between">
                            <span className="text-xs font-mono text-sky-100/65">
                                {file ? 'Click Run Analysis to classify flows & trigger SOAR policies' : 'Awaiting dataset selection'}
                            </span>

                            <button
                                type="submit"
                                disabled={!file || loading}
                                className="px-6 py-3 rounded-full bg-[#10B981] hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-bold text-sm tracking-wide shadow-[0_0_24px_rgba(16,185,129,0.35)] transition-all cursor-pointer"
                            >
                                {loading ? 'Analyzing Telemetry...' : 'Run Analysis'}
                            </button>
                        </div>
                    </form>
                </GlassCard>

                {/* Post-Analysis Telemetry & Results */}
                {analysisData && (
                    <div className="space-y-6">
                        
                        {/* 4 Frosted Summary Metrics */}
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                            <GlassCard hoverGlow className="p-5">
                                <p className="text-xs font-mono uppercase text-sky-100/70">Total Records Analyzed</p>
                                <p className="text-3xl font-bold text-white font-mono mt-2">
                                    {totalRecords.toLocaleString()}
                                </p>
                            </GlassCard>

                            <GlassCard hoverGlow className="p-5">
                                <p className="text-xs font-mono uppercase text-sky-100/70">Normal Traffic</p>
                                <p className="text-3xl font-bold text-[#10B981] font-mono mt-2">
                                    {normalCount.toLocaleString()}
                                </p>
                                <p className="text-xs font-mono text-emerald-200/75 mt-1">{normalPct}% of batch</p>
                            </GlassCard>

                            <GlassCard hoverGlow className="p-5">
                                <p className="text-xs font-mono uppercase text-sky-100/70">Detected Attacks</p>
                                <p className="text-3xl font-bold text-[#EF4444] font-mono mt-2">
                                    {attackCount.toLocaleString()}
                                </p>
                                <p className="text-xs font-mono text-red-200/75 mt-1">{attackPct}% anomaly rate</p>
                            </GlassCard>

                            <GlassCard hoverGlow className="p-5">
                                <p className="text-xs font-mono uppercase text-sky-100/70">SOAR Auto-Contained</p>
                                <p className="text-3xl font-bold text-sky-300 font-mono mt-2">
                                    {autoMitigated}
                                </p>
                                <p className="text-xs font-mono text-sky-200/75 mt-1">Playbook rules enforced</p>
                            </GlassCard>
                        </div>

                        {/* Visual Traffic Ratio Bar */}
                        <GlassCard className="p-5">
                            <div className="flex items-center justify-between text-xs font-mono mb-2.5">
                                <span className="text-[#10B981]">Normal ({normalPct}%)</span>
                                <span className="text-sky-100/70">Batch Classification Distribution</span>
                                <span className="text-[#EF4444]">Attack ({attackPct}%)</span>
                            </div>
                            <div className="w-full h-3 rounded-full bg-white/10 overflow-hidden flex border border-white/20">
                                <div
                                    style={{ width: `${normalPct}%` }}
                                    className="bg-[#10B981] h-full transition-all duration-500"
                                />
                                <div
                                    style={{ width: `${attackPct}%` }}
                                    className="bg-[#EF4444] h-full transition-all duration-500"
                                />
                            </div>
                        </GlassCard>

                        {/* Frosted Granular Results Table */}
                        <ResultsTable results={resultsList} />
                    </div>
                )}
            </div>
        </div>
    );
};

export default Workspace;
