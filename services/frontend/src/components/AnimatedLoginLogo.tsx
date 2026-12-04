import { useId } from 'react'

const colours = [
  {name:'Red',hex:'#ff565f'},
  {name:'Orange',hex:'#ff9e3d'},
  {name:'Parrot Green',hex:'#a2f536'},
  {name:'Pink',hex:'#ff68c5'},
  {name:'Yellow',hex:'#ffe65a'},
]

function colourMatrix(hex:string) {
  const rgb=[1,3,5].map(start=>parseInt(hex.slice(start,start+2),16)/255)
  // Retain the approved blue artwork's light/dark gradient while tinting only
  // saturated blue pixels. Dark background and white lettering stay untouched.
  return rgb.map(c=>`0 ${.55*c} ${.45*c} 0 0`).join(' ')+' -1.2 0 1.2 0 -0.1'
}

export function AnimatedLoginLogo({compact=false}:{compact?:boolean}) {
  const id='login-logo-'+useId().replace(/:/g,'')
  const source='/brand/securevpn-console.svg'
  return <div className={compact ? "vx-login-brand vx-sidebar-brand vx-sidebar-wordmark-only max-w-[240px]" : "vx-login-brand vx-login-wordmark-only mx-auto mb-7"}>
    <img src={source} alt="SECUREVPN — Secure VPN Console" decoding="async" fetchPriority="high" draggable={false} />
    {compact && <svg className="vx-sidebar-light-base" width="2168" height="725" viewBox="0 0 2168 725" aria-hidden="true" focusable="false">
      <defs><filter id={`${id}-light-base`} colorInterpolationFilters="sRGB">
        <feColorMatrix values="0.09 0 0 0 0 -0.855 1 0 0 0 -0.769 0 1 0 0 0 0 4 0 -0.5" />
      </filter></defs>
      <image href={source} width="2168" height="725" filter={`url(#${id}-light-base)`} />
    </svg>}
    <svg className="vx-login-colour-layer" width="2168" height="725" viewBox="0 0 2168 725" aria-hidden="true" focusable="false">
      <defs>
        <mask id={`${id}-accents`} maskUnits="userSpaceOnUse" x="0" y="0" width="2168" height="725">
          <rect x="1620" y="298" width="430" height="145" fill="white" />
        </mask>
        {colours.map((colour,index)=><filter key={colour.name} id={`${id}-tint-${index}`} colorInterpolationFilters="sRGB">
          <feColorMatrix values={colourMatrix(colour.hex)} />
        </filter>)}
      </defs>
      {colours.map((colour,index)=><g key={colour.name} className="vx-login-colour-phase" data-colour={colour.name}
        style={{animationDelay:`${index*2}s`}} mask={`url(#${id}-accents)`} filter={`url(#${id}-tint-${index})`}>
        <image href={source} width="2168" height="725" />
      </g>)}
    </svg>
  </div>
}
