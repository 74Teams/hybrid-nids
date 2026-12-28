const BLOCK_STATUS = {
  pending: "Đang chờ thực thi",
  active: "Đang chặn",
  apply_error: "Lỗi áp dụng, đang thử lại",
  remove_pending: "Chờ gỡ chặn · DROP có thể còn hiệu lực",
  remove_error: "Lỗi gỡ chặn · DROP có thể còn hiệu lực, đang thử lại",
  removed: "Đã gỡ",
  expired: "Đã hết hạn",
  cancelled: "Đã huỷ",
};
const BLOCK_OPEN = new Set(["pending", "active", "apply_error", "remove_pending", "remove_error"]);

async function postBlockChange(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "Lỗi " + response.status);
  return result;
}
