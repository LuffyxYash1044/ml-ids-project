import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import SecurityCopilot from '../components/SecurityCopilot';

describe('SecurityCopilot Component', () => {
    it('renders the floating Ask SentinelAI button initially', () => {
        render(<SecurityCopilot />);
        const button = screen.getByRole('button', { name: /Ask SentinelAI/i });
        expect(button).toBeDefined();
    });

    it('opens the chat drawer on click and shows initial message and prompt chips', () => {
        render(<SecurityCopilot />);
        const openButton = screen.getByRole('button', { name: /Ask SentinelAI/i });
        fireEvent.click(openButton);

        expect(screen.getByRole('heading', { level: 3 })).toBeDefined();
        expect(screen.getByText(/SentinelAI Copilot online/i)).toBeDefined();
        expect(screen.getByText('Inspect the top suspicious packets from my latest scan')).toBeDefined();
        expect(screen.getByText('Why were those rows flagged based on flags and bytes?')).toBeDefined();
        expect(screen.getByText('Summarize threats across my recent uploads')).toBeDefined();
        expect(screen.getByText('Give firewall rules to block the dominant attack type')).toBeDefined();
    });
});
