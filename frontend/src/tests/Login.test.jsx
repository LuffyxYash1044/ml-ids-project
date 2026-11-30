import { render, screen } from '@testing-library/react';
import { BrowserRouter } from 'react-router-dom';
import { test, expect } from 'vitest';
import Auth from '../pages/Auth';

test('renders the login and registration forms correctly', () => {
    render(
        <BrowserRouter>
            <Auth />
        </BrowserRouter>
    );
    
    // Verify that the core UI elements are present on the screen
    const emailInput = screen.getByPlaceholderText(/anna@gmail\.com|Email/i);
    const passwordInput = screen.getByPlaceholderText(/••••••••|Password/i);
    const submitButton = screen.getByRole('button', { name: /^Log In$/i });
    
    expect(emailInput).toBeDefined();
    expect(passwordInput).toBeDefined();
    expect(submitButton).toBeDefined();
});
