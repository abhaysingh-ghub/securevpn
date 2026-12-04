import {
  useEffect,
  useRef,
} from 'react'

type Node = {
  x: number
  y: number
  vx: number
  vy: number
  r: number
}

type Pulse = {
  a: Node
  b: Node
  t: number
  speed: number
}

const LINK_DISTANCE = 150
const PULSE_DISTANCE = 260
const PULSE_INTERVAL_MS = 380

/**
 * Peer mesh drawn behind the sign-in screen: drifting nodes, links that fade
 * in as nodes come within range, and packets travelling between them.
 */
export function CyberNetworkBackground() {
  const canvasRef =
    useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current

    if (!canvas) {
      return
    }

    const context = canvas.getContext('2d')

    if (!context) {
      return
    }

    const reducedMotion =
      window.matchMedia(
        '(prefers-reduced-motion: reduce)',
      ).matches

    let width = 0
    let height = 0
    let nodes: Node[] = []
    let pulses: Pulse[] = []
    let frame = 0

    const seed = () => {
      const count =
        Math.max(
          28,
          Math.floor(
            (width * height) / 38_000,
          ),
        )

      nodes = Array.from(
        { length: count },
        () => ({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.15,
          vy: (Math.random() - 0.5) * 0.15,
          r: Math.random() * 1.6 + 1,
        }),
      )

      pulses = []
    }

    const resize = () => {
      const ratio =
        Math.min(
          window.devicePixelRatio || 1,
          2,
        )

      width = canvas.clientWidth
      height = canvas.clientHeight

      canvas.width = Math.round(width * ratio)
      canvas.height = Math.round(height * ratio)

      context.setTransform(
        ratio,
        0,
        0,
        ratio,
        0,
        0,
      )

      seed()

      if (reducedMotion) {
        draw(false)
      }
    }

    const spawnPulse = () => {
      if (nodes.length < 2) {
        return
      }

      const a =
        nodes[
          Math.floor(
            Math.random() * nodes.length,
          )
        ]

      let b = a
      let tries = 0

      while (b === a && tries < 10) {
        tries += 1

        b =
          nodes[
            Math.floor(
              Math.random() * nodes.length,
            )
          ]
      }

      if (
        Math.hypot(a.x - b.x, a.y - b.y)
        < PULSE_DISTANCE
      ) {
        pulses.push({
          a,
          b,
          t: 0,
          speed:
            0.006 + Math.random() * 0.006,
        })
      }
    }

    function draw(animate: boolean) {
      if (!context) {
        return
      }

      context.clearRect(0, 0, width, height)

      for (
        let i = 0;
        i < nodes.length;
        i += 1
      ) {
        for (
          let j = i + 1;
          j < nodes.length;
          j += 1
        ) {
          const distance =
            Math.hypot(
              nodes[i].x - nodes[j].x,
              nodes[i].y - nodes[j].y,
            )

          if (distance >= LINK_DISTANCE) {
            continue
          }

          context.strokeStyle =
            `rgba(0,212,255,${
              (1 - distance / LINK_DISTANCE)
              * 0.14
            })`

          context.lineWidth = 1
          context.beginPath()
          context.moveTo(nodes[i].x, nodes[i].y)
          context.lineTo(nodes[j].x, nodes[j].y)
          context.stroke()
        }
      }

      for (const node of nodes) {
        if (animate) {
          node.x += node.vx
          node.y += node.vy

          if (node.x < 0 || node.x > width) {
            node.vx *= -1
          }

          if (node.y < 0 || node.y > height) {
            node.vy *= -1
          }
        }

        context.beginPath()

        context.arc(
          node.x,
          node.y,
          node.r,
          0,
          Math.PI * 2,
        )

        context.fillStyle = 'rgba(0,212,255,.55)'
        context.fill()
      }

      if (!animate) {
        return
      }

      pulses = pulses.filter(
        (pulse) => pulse.t < 1,
      )

      for (const pulse of pulses) {
        pulse.t += pulse.speed

        const x =
          pulse.a.x
          + (pulse.b.x - pulse.a.x) * pulse.t

        const y =
          pulse.a.y
          + (pulse.b.y - pulse.a.y) * pulse.t

        context.beginPath()
        context.arc(x, y, 2.2, 0, Math.PI * 2)
        context.fillStyle = 'rgba(0,212,255,.9)'
        context.shadowBlur = 10
        context.shadowColor = '#00d4ff'
        context.fill()
        context.shadowBlur = 0
      }
    }

    resize()
    window.addEventListener('resize', resize)

    if (reducedMotion) {
      return () => {
        window.removeEventListener(
          'resize',
          resize,
        )
      }
    }

    const loop = () => {
      draw(true)
      frame = window.requestAnimationFrame(loop)
    }

    frame = window.requestAnimationFrame(loop)

    const pulseTimer =
      window.setInterval(
        spawnPulse,
        PULSE_INTERVAL_MS,
      )

    return () => {
      window.removeEventListener(
        'resize',
        resize,
      )

      window.cancelAnimationFrame(frame)
      window.clearInterval(pulseTimer)
    }
  }, [])

  return (
    <div
      className="vx-backdrop"
      aria-hidden="true"
    >
      <canvas
        ref={canvasRef}
        className="vx-net"
      />

      <div className="vx-grid" />
      <div className="vx-sweep" />
      <div className="vx-vignette" />
    </div>
  )
}
