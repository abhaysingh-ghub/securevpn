import { useEffect, type Dispatch, type SetStateAction } from 'react'

// Only completed successes opt in; progress and errors remain visible.
export function useAutoDismissNotice(
  notice: string | null,
  setNotice: Dispatch<SetStateAction<string | null>>,
  completed: boolean,
) {
  useEffect(() => {
    if (!notice || !completed) return
    const timeout = window.setTimeout(() => {
      setNotice(current => current === notice ? null : current)
    }, 5000)
    return () => window.clearTimeout(timeout)
  }, [notice, setNotice, completed])
}
