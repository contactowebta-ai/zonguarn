function ZonguarnLogo({ size = 40 }: { size?: number }) {
  const sq = size;
  const r = sq * 0.14;
  const stroke = Math.max(2, sq * 0.11);
  const dotR = sq * 0.13;
  const dotCx = sq - dotR - stroke * 0.5 - 1;
  const dotCy = dotR + stroke * 0.5 + 1;

  return (
    <svg width={sq} height={sq} viewBox={`0 0 ${sq} ${sq}`} fill="none" aria-label="Zonguarn icon">
      <rect
        x={stroke / 2}
        y={stroke / 2}
        width={sq - stroke}
        height={sq - stroke}
        rx={r}
        stroke="#F4F4F5"
        strokeWidth={stroke}
      />
      <circle cx={dotCx} cy={dotCy} r={dotR} fill="#E5221D" />
    </svg>
  );
}

export default function App() {
  return (
    <div className="size-full flex items-center justify-center bg-[#09090B]">
      <div className="flex items-center gap-4">
        <ZonguarnLogo size={40} />
        <span
          style={{
            fontFamily: "'Space Grotesk', sans-serif",
            fontWeight: 800,
            letterSpacing: "-0.03em",
            fontSize: "2rem",
            color: "#F4F4F5",
            lineHeight: 1,
          }}
        >
          Zonguarn
        </span>
      </div>
    </div>
  );
}
