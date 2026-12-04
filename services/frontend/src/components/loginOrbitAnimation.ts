export function attachLoginOrbit(container: HTMLElement, canvas: HTMLCanvasElement) {
  const renderingContext = canvas.getContext('2d')
  if (!renderingContext) return null
  const context = renderingContext
  const motion = matchMedia('(prefers-reduced-motion: reduce)')
  const bands = [
    { radius: 227, speed: .115, phase: .25, arcs: [[.08, 1.25], [1.58, 2.54], [3.08, 4.42], [5.12, 5.89]] },
    { radius: 272, speed: -.076, phase: 1.14, arcs: [[.2, .87], [1.35, 2.35], [2.89, 3.56], [4.1, 5.33], [5.62, 6.02]] },
    { radius: 324, speed: .049, phase: .23, arcs: [[.19, 1.01], [1.72, 2.95], [3.63, 4.47], [5.13, 5.86]] },
    { radius: 377, speed: -.032, phase: 1.71, arcs: [[.2, .86], [1.55, 2.81], [3.28, 3.9], [4.67, 5.89]] },
  ]
  let width = 0, height = 0, frameId = 0, targetX = 0, targetY = 0, offsetX = 0, offsetY = 0
  let dragging = false, rejected = false, errorAmount = 0, errorAt = 0, lastTime = 0
  const tau = Math.PI * 2
  const clamp = (value: number, size: number) => Math.max(-size, Math.min(size, value))
  const blend = (a: number[], b: number[], amount: number) => a.map((value, index) => Math.round(value + (b[index] - value) * amount))
  const colour = (rgb: number[], alpha: number) => `rgba(${rgb.join(',')},${alpha})`

  function resize() {
    const ratio = Math.min(window.devicePixelRatio, 2)
    const rect = container.getBoundingClientRect()
    width = rect.width
    height = rect.height
    canvas.width = Math.round(width * ratio)
    canvas.height = Math.round(height * ratio)
    context.setTransform(ratio, 0, 0, ratio, 0, 0)
  }

  function move(event: PointerEvent) {
    if (motion.matches) return
    const rect = container.getBoundingClientRect()
    const strength = dragging ? 0.16 : 0.075
    targetX = clamp((event.clientX - rect.left - width / 2) * strength, dragging ? 70 : 34)
    targetY = clamp((event.clientY - rect.top - height / 2) * strength, dragging ? 52 : 25)
  }

  function startDrag(event: PointerEvent) {
    if (motion.matches || event.button !== 0 || !(event.target instanceof Element) || event.target.closest('input, button, a, label, form')) return
    event.preventDefault()
    dragging = true
    move(event)
  }

  function endDrag(event: PointerEvent) {
    dragging = false
    move(event)
  }

  function resetPointer() {
    dragging = false
    targetX = 0
    targetY = 0
  }

  function draw(seconds: number) {
    lastTime = seconds
    const reduced = motion.matches
    const time = reduced ? 0 : seconds
    offsetX += ((reduced ? 0 : targetX) - offsetX) * .14
    offsetY += ((reduced ? 0 : targetY) - offsetY) * .14
    errorAmount = reduced ? Number(rejected) : errorAmount + (Number(rejected) - errorAmount) * .19
    const edge = blend([45, 166, 255], [255, 75, 109], errorAmount)
    const glow = blend([17, 98, 233], [230, 36, 71], errorAmount)
    const scale = Math.max(.56, Math.min(1.04, width / 1020, height / 780))
    const drift = reduced ? 0 : Math.sin(time * .55) * 2
    const cx = width / 2 + offsetX
    const cy = height / 2 - 10 + offsetY + drift
    context.clearRect(0, 0, width, height)

    const haze = context.createRadialGradient(cx, cy, 120 * scale, cx, cy, 475 * scale)
    haze.addColorStop(0, colour(glow, .025))
    haze.addColorStop(.55, colour(glow, .095))
    haze.addColorStop(1, colour(glow, 0))
    context.fillStyle = haze
    context.fillRect(0, 0, width, height)

    context.lineCap = 'round'
    for (const [index, band] of bands.entries()) {
      const radius = band.radius * scale
      const angle = band.phase + time * band.speed + offsetX * .0018
      const yRadius = radius * .92
      context.beginPath()
      context.ellipse(cx, cy, radius, yRadius, 0, 0, tau)
      context.strokeStyle = colour(edge, .11 - index * .014)
      context.lineWidth = 1
      context.stroke()
      for (const [segment, [start, end]] of band.arcs.entries()) {
        const intensity = (.69 - index * .105) * (segment % 2 ? .65 : 1)
        context.beginPath()
        context.ellipse(cx, cy, radius, yRadius, 0, start + angle, end + angle)
        context.strokeStyle = colour(edge, intensity)
        context.lineWidth = (index === 0 ? 2.25 : 1.6) * scale
        context.shadowColor = colour(glow, .56)
        context.shadowBlur = 9 * scale
        context.stroke()
      }
      context.shadowBlur = 0
      const marker = angle + band.arcs[0][1]
      const x = cx + Math.cos(marker) * radius
      const y = cy + Math.sin(marker) * yRadius
      context.beginPath()
      context.arc(x, y, (index ? 2.4 : 3.2) * scale, 0, tau)
      context.fillStyle = colour(edge, .82 - index * .1)
      context.fill()
    }

    if (!reduced && errorAmount > .03) {
      const age = Math.max(0, seconds - errorAt)
      for (let i = 0; i < 37; i++) {
        const life = (age * (.8 + (i % 4) * .12) + i * .073) % 1
        const angle = i * 2.39996 + time * .06
        const radius = (230 + (i % 4) * 47) * scale
        const x = cx + Math.cos(angle) * (radius + life * 17)
        const y = cy + Math.sin(angle) * radius * .92 + life * (23 + i % 6 * 5)
        const opacity = Math.sin(life * Math.PI) * errorAmount * (.25 + (i % 3) * .12)
        context.beginPath()
        context.moveTo(x - 1.5, y - (4 + i % 5))
        context.lineTo(x, y)
        context.strokeStyle = colour(edge, opacity)
        context.lineWidth = i % 4 ? .95 : 1.5
        context.stroke()
      }
    }
  }

  const observer = new ResizeObserver(() => {
    resize()
    if (motion.matches) draw(lastTime)
  })
  observer.observe(container)
  resize()
  container.addEventListener('pointermove', move)
  container.addEventListener('pointerdown', startDrag)
  container.addEventListener('pointerleave', resetPointer)
  container.addEventListener('pointercancel', resetPointer)
  window.addEventListener('pointerup', endDrag)
  function animate(timestamp: number) {
    draw(timestamp / 1000)
    frameId = requestAnimationFrame(animate)
  }
  function updateMotion() {
    cancelAnimationFrame(frameId)
    if (motion.matches) {
      offsetX = 0
      offsetY = 0
      resetPointer()
      draw(lastTime)
    } else {
      frameId = requestAnimationFrame(animate)
    }
  }
  motion.addEventListener('change', updateMotion)
  updateMotion()
  return {
    setRejected(value: boolean) {
      if (value && !rejected) errorAt = lastTime
      rejected = value
      if (motion.matches) draw(lastTime)
    },
    dispose() {
      observer.disconnect()
      motion.removeEventListener('change', updateMotion)
      cancelAnimationFrame(frameId)
      container.removeEventListener('pointermove', move)
      container.removeEventListener('pointerdown', startDrag)
      container.removeEventListener('pointerleave', resetPointer)
      container.removeEventListener('pointercancel', resetPointer)
      window.removeEventListener('pointerup', endDrag)
      context.clearRect(0, 0, width, height)
    },
  }
}
