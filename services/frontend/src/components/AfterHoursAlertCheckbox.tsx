type Props = {
  checked: boolean
  onChange: (checked: boolean) => void
  disabled: boolean
  turnOff?: boolean
}

export function AfterHoursAlertCheckbox({ checked, onChange, disabled, turnOff = false }: Props) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={event => onChange(event.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 rounded border-edge"
      />
      <span className="font-medium text-ink">
        {turnOff && 'Turn off '}After-Office-Hours-VPN-Connection-Alerts <span className="font-normal text-warn">(Optional)</span>
      </span>
    </label>
  )
}
