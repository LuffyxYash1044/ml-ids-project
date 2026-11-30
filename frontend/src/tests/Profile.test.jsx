import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';
import Profile from '../pages/Profile';
import api from '../services/api';

vi.mock('../services/api', () => ({
    default: {
        get: vi.fn(),
        patch: vi.fn(),
    },
}));

describe('Profile Page Component', () => {
    it('renders analyst identity, telemetry cards, and rotation form', async () => {
        api.get.mockResolvedValueOnce({
            data: {
                analyst: {
                    username: 'lead_analyst',
                    email: 'lead@sentinel.local',
                    role: 'SOC Analyst • Tier 2',
                    joined_at: '2026-11-27 12:00:00',
                },
                metrics: {
                    total_runs: 42,
                    total_packets: 15000,
                    total_attacks: 350,
                    active_rules: 5,
                },
            },
        });

        render(
            <BrowserRouter>
                <Profile />
            </BrowserRouter>
        );

        // Check header and credential rotation elements
        expect(screen.getByText(/Analyst Credential Rotation/i)).toBeDefined();

        // Wait for profile data to load
        await waitFor(() => {
            expect(screen.getByText('lead_analyst')).toBeDefined();
            expect(screen.getByText('lead@sentinel.local')).toBeDefined();
            expect(screen.getByText('42')).toBeDefined();
            expect(screen.getByText('15,000')).toBeDefined();
        });
    });
});
