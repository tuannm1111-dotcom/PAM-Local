import axios from "axios";

export const api = axios.create();

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("pam_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});
