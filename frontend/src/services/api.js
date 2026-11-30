import axios from 'axios';

// Point to your Flask API running on port 5000
const API_URL = 'http://localhost:5000/api';

const api = axios.create({
    baseURL: API_URL
});

// Automatically attach the JWT token to every request if it exists
api.interceptors.request.use((config) => {
    const token = localStorage.getItem('jwt_token');
    if (token) {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

export default api;

