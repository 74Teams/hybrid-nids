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
  let key = "";
  try { key = localStorage.getItem("nidsApiKey") || ""; } catch (e) { /* Trình duyệt chặn localStorage */ }
  let response;
  for (let attempt = 0; attempt < 2; attempt++) {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status !== 401 || attempt > 0) break;
    key = prompt("Nhập API key (NIDS_API_KEY) để quản lý chặn IP:", "");
    if (!key) throw new Error("Cần API key để quản lý chặn IP");
  }
  const result = await response.json();
  if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "Lỗi " + response.status);
  try { localStorage.setItem("nidsApiKey", key); } catch (e) { /* Trình duyệt chặn localStorage */ }
  return result;
}
