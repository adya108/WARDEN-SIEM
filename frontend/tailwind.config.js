/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Consolas', 'monospace'],
      },
      colors: {
        cyber: {
          bg: '#050811',
          panel: '#0a1020',
          card: '#0e1629',
          border: '#1a2744',
          cyan: '#00f0ff',
          blue: '#3b82f6',
          indigo: '#6366f1',
        },
      },
      boxShadow: {
        neon: '0 0 18px rgba(0, 240, 255, 0.14)',
        'neon-strong': '0 0 24px rgba(0, 240, 255, 0.28)',
      },
    },
  },
  plugins: [],
};
