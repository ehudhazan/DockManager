// File: src/eh.DockManager.Client/tailwind.config.js
/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        ink: {
          950: 'rgb(var(--ink-950) / <alpha-value>)',
          900: 'rgb(var(--ink-900) / <alpha-value>)',
          850: 'rgb(var(--ink-850) / <alpha-value>)',
          800: 'rgb(var(--ink-800) / <alpha-value>)',
          700: 'rgb(var(--ink-700) / <alpha-value>)',
          600: 'rgb(var(--ink-600) / <alpha-value>)'
        },
        fg: {
          primary: 'rgb(var(--fg-primary) / <alpha-value>)',
          secondary: 'rgb(var(--fg-secondary) / <alpha-value>)',
          muted: 'rgb(var(--fg-muted) / <alpha-value>)',
          subtle: 'rgb(var(--fg-subtle) / <alpha-value>)'
        },
        surface: {
          canvas: 'rgb(var(--ink-950) / <alpha-value>)',
          chrome: 'rgb(var(--ink-900) / <alpha-value>)',
          card: 'rgb(var(--ink-850) / <alpha-value>)',
          raised: 'rgb(var(--ink-800) / <alpha-value>)'
        },
        line: {
          subtle: 'rgb(var(--ink-800) / <alpha-value>)',
          strong: 'rgb(var(--ink-700) / <alpha-value>)'
        },
        accent: {
          DEFAULT: 'rgb(var(--accent) / <alpha-value>)',
          soft: 'rgb(var(--accent-soft) / <alpha-value>)',
          muted: 'rgb(var(--accent-muted) / <alpha-value>)'
        },
        ok: '#10b981',
        warn: '#f59e0b',
        bad: '#ef4444'
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace']
      },
      keyframes: {
        pulseSoft: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.35' }
        },
        // `translate`/`scale` are independent CSS properties, so they animate without clobbering
        // positioning transforms on mobile or desktop toasts.
        toastIn: {
          '0%': { opacity: '0', translate: '0 0.75rem', scale: '0.97' },
          '100%': { opacity: '1', translate: '0 0', scale: '1' }
        },
        toastOut: {
          '0%': { opacity: '1', translate: '0 0', scale: '1' },
          '100%': { opacity: '0', translate: '0 0.6rem', scale: '0.98' }
        }
      },
      animation: {
        pulseSoft: 'pulseSoft 1.6s ease-in-out infinite',
        toastIn: 'toastIn 280ms cubic-bezier(0.22, 1, 0.36, 1) both',
        toastOut: 'toastOut 200ms ease-in both'
      }
    }
  },
  plugins: []
};
