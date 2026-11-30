import { render, screen, fireEvent, act } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';
import LiveMonitor from '../pages/LiveMonitor';

// Mock socket.io-client
let eventHandlers = {};
const mockSocket = {
    on: (event, handler) => { eventHandlers[event] = handler; },
    off: (event) => { delete eventHandlers[event]; },
    emit: (event, data) => {},
    disconnect: () => {}
};

vi.mock('socket.io-client', () => ({
    io: () => mockSocket
}));

test('LiveMonitor renders and handles new_packet without crashing', () => {
    render(
        <BrowserRouter>
            <LiveMonitor />
        </BrowserRouter>
    );

    const startBtn = screen.getByRole('button', { name: /Start Simulation/i });
    expect(startBtn).toBeDefined();

    // Click start simulation
    fireEvent.click(startBtn);

    // Simulate receiving a packet
    act(() => {
        if (eventHandlers['new_packet']) {
            eventHandlers['new_packet']({
                id: 1,
                timestamp: '19:30:00',
                protocol: 'tcp',
                service: 'http',
                prediction: 'Attack',
                confidence: 99.5
            });
        }
    });

    // Check if threat stat updated
    expect(screen.getAllByText('1').length).toBeGreaterThanOrEqual(1);
});

test('LiveMonitor renders auto-containment banner on soar_action mitigated packet', () => {
    render(
        <BrowserRouter>
            <LiveMonitor />
        </BrowserRouter>
    );

    act(() => {
        if (eventHandlers['packet_update']) {
            eventHandlers['packet_update']({
                id: 42,
                timestamp: '19:35:00',
                protocol: 'tcp',
                service: 'http',
                prediction: 'Attack',
                confidence: 98.7,
                soar_action: {
                    mitigated: true,
                    policy_name: 'Critical Intrusion Auto-Drop',
                    firewall_rule: 'iptables -A INPUT -p tcp -m conntrack --ctstate NEW,INVALID -j DROP'
                }
            });
        }
    });

    expect(screen.getByText(/SOAR Auto-Containment Triggered/i)).toBeDefined();
    expect(screen.getByText(/AUTO-BLOCKED/i)).toBeDefined();
    expect(screen.getByText(/Live Flows Blocked/i)).toBeDefined();
});
