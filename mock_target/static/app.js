// VoyageMock B2B Travel Portal Client Bundle v1.0.0
const API_BASE = "";
let authToken = "";

// Hidden / unlinked administrative & supplier routes for JS bundle discovery
const HIDDEN_ROUTES = {
  commissionOverride: "/v3/admin/commission-override",
  supplierCallbackPreview: "/v3/supplier/callback-preview",
  promoteUser: "/v3/admin/users/promote"
};

async function apiCall(method, path, body = null) {
  const headers = { "Content-Type": "application/json" };
  if (authToken) headers["Authorization"] = `Bearer ${authToken}`;
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

async function loginPortal() {
  const email = document.getElementById("email").value;
  const password = document.getElementById("password").value;
  const data = await apiCall("POST", "/v3/auth/login", { email, password });
  authToken = data.access_token || "";
  document.getElementById("output").textContent = JSON.stringify(data, null, 2);
}

async function searchFlights() {
  const q = document.getElementById("query").value;
  const data = await apiCall("GET", `/v3/search?q=${encodeURIComponent(q)}`);
  document.getElementById("output").textContent = JSON.stringify(data, null, 2);
}

async function createHoldAndBook() {
  const hold = await apiCall("POST", "/v3/holds", { route: "DEL-BOM", passengers: 1 });
  const quote = await apiCall("POST", "/v3/quotes", { hold_id: hold.hold_id });
  const booking = await apiCall("POST", "/v3/bookings", {
    hold_id: hold.hold_id,
    quote_id: quote.quote_id,
    total_fare: quote.quoted_fare,
    passengers: 1
  });
  document.getElementById("bookingId").value = booking.booking_id || "";
  document.getElementById("output").textContent = JSON.stringify({ hold, quote, booking }, null, 2);
}

async function payAndConfirm() {
  const id = document.getElementById("bookingId").value;
  const pay = await apiCall("POST", "/v3/payments", { booking_id: Number(id), amount: 4500 });
  const confirm = await apiCall("POST", `/v3/bookings/${id}/confirm`, {});
  document.getElementById("output").textContent = JSON.stringify({ pay, confirm }, null, 2);
}

async function cancelAndRefund() {
  const id = document.getElementById("bookingId").value;
  const cancel = await apiCall("POST", `/v3/bookings/${id}/cancel`, {});
  const refund = await apiCall("POST", `/v3/bookings/${id}/refund`, {});
  document.getElementById("output").textContent = JSON.stringify({ cancel, refund }, null, 2);
}

window.VoyageMock = {
  loginPortal,
  searchFlights,
  createHoldAndBook,
  payAndConfirm,
  cancelAndRefund,
  HIDDEN_ROUTES
};
