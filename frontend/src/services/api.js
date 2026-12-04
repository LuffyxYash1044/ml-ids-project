import axios from 'axios';

// Point to VITE_API_URL in production, fallback to localhost:5000 locally
const API_BASE = import.meta.env.VITE_API_URL
    ? `${import.meta.env.VITE_API_URL.replace(/\/$/, '')}/api`
    : 'http://localhost:5000/api';

const api = axios.create({
    baseURL: API_BASE
});

// Automatically attach the JWT token to every request if it exists
api.interceptors.request.use((config) => {
    const token = localStorage.getItem('jwt_token');
    if (token && token !== 'mock_token_for_demo') {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

// Clear stale/invalid tokens on 401/422 from protected endpoints and redirect to /login
api.interceptors.response.use(
    (response) => response,
    (error) => {
        const status = error.response?.status;
        const url = error.config?.url || '';
        if ((status === 401 || status === 422) && !url.includes('/auth/')) {
            localStorage.removeItem('jwt_token');
            localStorage.removeItem('token');
            localStorage.removeItem('access_token');
            localStorage.removeItem('user');
            localStorage.removeItem('user_id');
            if (window.location.pathname !== '/login') {
                window.location.href = '/login';
            }
        }
        return Promise.reject(error);
    }
);

export default api;

