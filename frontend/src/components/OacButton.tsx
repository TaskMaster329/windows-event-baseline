import { Link } from "react-router-dom";

type Props = {
  to?: string;
  className?: string;
  title?: string;
};

/** Deep-link into OAC №130/№98 compliance view. Read-only overlay — never mutates DB. */
export default function OacButton({
  to = "/oac",
  className = "btn-ghost",
  title = "Оценка покрытия Приказов ОАЦ №130 / №98 по уже загруженным Event ID (БД не изменяется)",
}: Props) {
  return (
    <Link className={className} to={to} title={title}>
      Соответствие Приказам ОАЦ
    </Link>
  );
}
