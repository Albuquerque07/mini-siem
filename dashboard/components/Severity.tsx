export default function Severity({ value }: { value: string }) {
  return <span className={`badge sev-${value}`}>{value}</span>;
}
