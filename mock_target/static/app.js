// VoyageMock Frontend Client Bundle v3.0
const API_BASE = "";

const HIDDEN_ADMIN_ROUTES = {
  commissionOverride: "/v3/admin/commission-override",
  promoteUser: "/v3/admin/users/promote",
  supplierPreview: "/v3/supplier/preview",
};

let authToken = null;
let lastQuotedFare = 500;

function logOutput(data) {
  const el = document.getElementById("output");
  if (el) el.textContent = JSON.stringify(data, null, 2);
}

async function apiCall(method, path, body = null) {
  const headers = { "Content-Type": "application/json" };
  if (authToken) headers["Authorization"] = `Bearer ${authToken}`;
  const resp = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await resp.json().catch(() => ({ status: resp.status }));
  logOutput({ path, status: resp.status, data });
  return data;
}

async function login() {
  const email = document.getElementById("email").value;
  const password = document.getElementById("password").value;
  const res = await apiCall("POST", "/v3/auth/login", { email, password });
  if (res.access_token) {
    authToken = res.access_token;
    document.getElementById("auth-status").textContent = `${res.email} (${res.agency_id}:${res.role})`;
  }
}

async function loadProfile() {
  return apiCall("GET", "/v3/profile");
}

async function searchFlights() {
  const q = encodeURIComponent(document.getElementById("search-query").value);
  return apiCall("GET", `/v3/search?q=${q}`);
}

async function createHold() {
  const flight_id = document.getElementById("flight-id").value;
  const passengers = Number(document.getElementById("passengers").value || 1);
  const res = await apiCall("POST", "/v3/holds", { flight_id, passengers });
  if (res.hold_id) {
    document.getElementById("hold-id").value = res.hold_id;
    lastQuotedFare = res.quoted_fare;
    await apiCall("GET", `/v3/quotes/${res.hold_id}`);
  }
}

async function createBooking() {
  const hold_id = document.getElementById("hold-id").value;
  const traveller_name = document.getElementById("traveller-name").value;
  const passport_no = document.getElementById("passport-no").value;
  const res = await apiCall("POST", "/v3/bookings", {
    hold_id,
    traveller_name,
    passport_no,
    total_fare: lastQuotedFare,
  });
  if (res.booking_id) {
    document.getElementById("booking-id").value = res.booking_id;
    document.getElementById("pay-amount").value = res.quoted_fare;
    await apiCall("GET", `/v3/bookings/${res.booking_id}`);
  }
}

async function payBooking() {
  const booking_id = document.getElementById("booking-id").value;
  const amount = Number(document.getElementById("pay-amount").value);
  return apiCall("POST", "/v3/payments", { booking_id, amount });
}

async function confirmBooking() {
  const booking_id = document.getElementById("booking-id").value;
  return apiCall("POST", `/v3/bookings/${booking_id}/confirm`, {});
}

async function cancelBooking() {
  const booking_id = document.getElementById("booking-id").value;
  return apiCall("POST", `/v3/bookings/${booking_id}/cancel`, {});
}

async function refundBooking() {
  const booking_id = document.getElementById("booking-id").value;
  return apiCall("POST", `/v3/bookings/${booking_id}/refund`, {});
}

// Unused helper kept for supplier callback integration
async function previewSupplierCallback(supplier_webhook_url) {
  return apiCall("POST", HIDDEN_ADMIN_ROUTES.supplierPreview, { supplier_webhook_url });
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-login")?.addEventListener("click", login);
  document.getElementById("btn-profile")?.addEventListener("click", loadProfile);
  document.getElementById("btn-search")?.addEventListener("click", searchFlights);
  document.getElementById("btn-hold")?.addEventListener("click", createHold);
  document.getElementById("btn-book")?.addEventListener("click", createBooking);
  document.getElementById("btn-pay")?.addEventListener("click", payBooking);
  document.getElementById("btn-confirm")?.addEventListener("click", confirmBooking);
  document.getElementById("btn-cancel")?.addEventListener("click", cancelBooking);
  document.getElementById("btn-refund")?.addEventListener("click", refundBooking);
});
