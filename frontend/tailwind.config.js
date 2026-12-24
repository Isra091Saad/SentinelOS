/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#040711',
          900: '#070c1a',
          850: '#0a1122',
          800: '#0e172d',
          700: '#162240',
        },
        cyber: {
          cyan: '#00f0ff',
          blue: '#3b82f6',
          purple: '#8b5cf6',
          emerald: '#10b981',
          amber: '#f59e0b',
          orange: '#f97316',
          red: '#ef4444',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 24px rgba(0, 240, 255, 0.14)',
        'glow-blue': '0 0 24px rgba(59, 130, 246, 0.2)',
        'glow-red': '0 0 24px rgba(239, 68, 68, 0.22)',
      },
    },
  },
  plugins: [],
};
