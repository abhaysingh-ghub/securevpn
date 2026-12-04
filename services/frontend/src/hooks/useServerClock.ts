import {
  useEffect,
  useState,
} from 'react'

export function useServerClock(
  serverTimeUtc: string | undefined,
  tickSeconds: number,
  serverReceivedAtMs: number,
) {
  const [localNowMs, setLocalNowMs] =
    useState(() => Date.now())

  useEffect(() => {
    const intervalMs =
      Math.max(
        1,
        tickSeconds,
      ) * 1000

    const timer = window.setInterval(
      () => {
        setLocalNowMs(
          Date.now(),
        )
      },
      intervalMs,
    )

    return () => {
      window.clearInterval(timer)
    }
  }, [tickSeconds])

  const serverMs =
    serverTimeUtc
      ? Date.parse(serverTimeUtc)
      : Number.NaN

  if (
    Number.isNaN(serverMs)
    || serverReceivedAtMs <= 0
  ) {
    return new Date(localNowMs)
  }

  const elapsedMs =
    Math.max(
      0,
      localNowMs
      - serverReceivedAtMs,
    )

  return new Date(
    serverMs + elapsedMs,
  )
}
