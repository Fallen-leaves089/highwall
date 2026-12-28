import { useContext } from 'react';
import { LanguageContext, type LanguageState } from './languageContext';

export function useTranslation(): LanguageState {
  const context = useContext(LanguageContext);
  if (!context) {
    throw new Error('useTranslation must be used inside a LanguageProvider.');
  }
  return context;
}
