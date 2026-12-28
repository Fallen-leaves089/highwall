import { createContext } from 'react';
import type { Language, TranslationKey } from './translations';

export type TranslateVars = Record<string, string | number>;

export interface LanguageState {
  language: Language;
  setLanguage: (language: Language) => void;
  t: (key: TranslationKey, vars?: TranslateVars) => string;
}

export const LanguageContext = createContext<LanguageState | null>(null);
