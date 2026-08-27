const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

const state = {
  current: "login",
  regUserId: null,
  regEmailChallenge: null,
  regSmsChallenge: null,
  loginChallenge: null,
  loginEmail: "",
  rememberMe: false,
  regEmail: "",
  regMobile: "",
  mfaSetup: null,
};

function show(name) {
  $$(".screen").forEach((s) => s.classList.remove("active"));
  $(`#screen-${name}`).classList.add("active");
  state.current = name;
  $("#progress").textContent =
    name === "login" || name === "dashboard" ? "" : "SecureID • IAM";
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function toast(message) {
  const el = $("#toast");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(window.__toast);
  window.__toast = setTimeout(() => el.classList.remove("show"), 2800);
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  let data = {};
  try {
    data = await response.json();
  } catch {}
  if (!response.ok) {
    const error = new Error(data.error || "Something went wrong.");
    Object.assign(error, data);
    error.status = response.status;
    throw error;
  }
  return data;
}

function setupOtp(containerId, onComplete) {
  const container = document.getElementById(containerId);
  container.innerHTML = "";
  for (let i = 0; i < 6; i++) {
    const input = document.createElement("input");
    input.inputMode = "numeric";
    input.maxLength = 1;
    input.autocomplete = i === 0 ? "one-time-code" : "off";
    input.setAttribute("aria-label", `Digit ${i + 1}`);
    input.addEventListener("input", () => {
      input.value = input.value.replace(/\D/g, "");
      if (input.value && i < 5) container.children[i + 1].focus();
      const value = [...container.querySelectorAll("input")]
        .map((x) => x.value)
        .join("");
      if (value.length === 6) onComplete(value);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && !input.value && i > 0)
        container.children[i - 1].focus();
    });
    container.appendChild(input);
  }
}

function countdown(elementId, seconds, onEnd) {
  let left = seconds;
  const el = document.getElementById(elementId);
  if (!el) return;
  clearInterval(el.__timer);
  const tick = () => {
    const m = String(Math.floor(left / 60)).padStart(2, "0");
    const s = String(left % 60).padStart(2, "0");
    el.textContent = `${m}:${s}`;
    if (left <= 0) {
      clearInterval(el.__timer);
      if (onEnd) onEnd();
      return;
    }
    left--;
  };
  tick();
  el.__timer = setInterval(tick, 1000);
}

function resetOtpInputs(containerId) {
  const container = document.getElementById(containerId);
  if (container)
    [...container.querySelectorAll("input")].forEach((i) => (i.value = ""));
}

async function completeLoginOtp(value) {
  $("#login-otp-error").textContent = "";
  try {
    const data = await api("/api/verify-login-otp", {
      method: "POST",
      body: JSON.stringify({
        challengeId: state.loginChallenge,
        otp: value,
        rememberMe: state.rememberMe,
      }),
    });
    if (data.ok) {
      $("#dashboard-user").textContent = `Welcome, ${data.user.fullName}.`;
      show("dashboard");
      toast("Login successful.");
    }
  } catch (e) {
    if (e.code === "OTP_EXPIRED") {
      $("#expired-email").textContent = state.loginEmail;
      show("login-expired");
    } else if (e.code === "MAX_ATTEMPTS") {
      $("#login-otp-error").textContent =
        "Maximum attempts reached. Please request a new code.";
      toast("Maximum OTP attempts reached.");
    } else {
      $("#wrong-email").textContent = state.loginEmail;
      $("#wrong-attempts").textContent = e.attemptsLeft ?? 0;
      show("login-wrong");
    }
  }
}

async function startLogin(email, password, rememberMe, errorScreen = false) {
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ email, password, rememberMe }),
    });
    state.rememberMe = rememberMe;
    if (!data.mfaRequired) {
      $("#dashboard-user").textContent = `Welcome, ${data.user.fullName}.`;
      show("dashboard");
      toast("Login successful.");
      return;
    }
    state.loginEmail = email;
    state.loginChallenge = data.challengeId;
    $("#login-otp-email").textContent = email;
    show("method");
  } catch (e) {
    if (!errorScreen) {
      $("#invalid-email").value = email;
      $("#invalid-password").value = password;
      $("#login-error").textContent =
        e.error || "Invalid email or password. Please try again.";
      show("invalid-login");
    } else {
      $("#login-error").textContent =
        e.error || "Invalid email or password. Please try again.";
      toast("Invalid credentials.");
    }
  }
}

$("#login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  startLogin(
    $("#login-email").value,
    $("#login-password").value,
    $("#remember").checked
  );
});

$("#invalid-login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  startLogin(
    $("#invalid-email").value,
    $("#invalid-password").value,
    $("#invalid-remember").checked,
    true
  );
});

$("#go-register").onclick = () => show("register");
$("#go-register-2").onclick = () => show("register");
$("#forgot-btn").onclick = () =>
  toast("Forgot-password flow is outside the provided assignment screens.");
$("#google-btn").onclick = () =>
  toast("Google sign-in is a UI placeholder for this assignment.");

$$("[data-toggle]").forEach((btn) => {
  btn.onclick = () => {
    const input = document.getElementById(btn.dataset.toggle);
    input.type = input.type === "password" ? "text" : "password";
  };
});

$$(".method").forEach((method) => {
  method.addEventListener("click", () => {
    const group = method.parentElement;
    group
      .querySelectorAll(".method")
      .forEach((x) => x.classList.remove("selected"));
    method.classList.add("selected");
    const radio = method.querySelector("input");
    if (radio) radio.checked = true;
  });
});

$("#method-continue").onclick = async () => {
  const selected = document.querySelector(
    'input[name="login-method"]:checked'
  )?.value;
  if (selected === "email") {
    try {
      const data = await api("/api/send-email-otp", {
        method: "POST",
        body: JSON.stringify({ challengeId: state.loginChallenge }),
      });
      state.loginChallenge = data.challengeId;
    } catch (e) {
      toast(e.error || "Could not send email OTP.");
      return;
    }
    $("#login-otp-email").textContent = state.loginEmail;
    setupOtp("login-otp-inputs", completeLoginOtp);
    show("login-otp");
    countdown("login-timer", 165, () => show("login-expired"));
  } else {
    toast(
      "This reference screen is prepared for email OTP. SMS/authenticator options are represented in the UI."
    );
  }
};

$("#login-new-code").onclick = async () => {
  try {
    const data = await api("/api/send-email-otp", {
      method: "POST",
      body: JSON.stringify({ challengeId: state.loginChallenge }),
    });
    state.loginChallenge = data.challengeId;
    setupOtp("login-otp-inputs", completeLoginOtp);
    show("login-otp");
    countdown("login-timer", 165, () => show("login-expired"));
    toast("A new code was generated. Check the server console.");
  } catch (e) {
    toast(e.error || "Could not resend code.");
  }
};

$("#register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const password = $("#reg-password").value;
  if (!$("#terms").checked)
    return toast("Please accept the Terms & Conditions and Privacy Policy.");
  try {
    const data = await api("/api/register", {
      method: "POST",
      body: JSON.stringify({
        fullName: $("#full-name").value,
        email: $("#reg-email").value,
        mobile: `${$("#country").value} ${$("#mobile").value}`,
        password,
      }),
    });
    state.regEmail = $("#reg-email").value;
    state.regMobile = `${$("#country").value} ${$("#mobile").value}`;
    state.regEmailChallenge = data.challengeId;
    $("#reg-email-display").textContent = state.regEmail;
    setupOtp("reg-email-inputs", verifyRegEmail);
    show("reg-email");
    countdown("reg-email-timer", 165);
  } catch (e) {
    toast(e.error || "Registration failed.");
  }
});

async function verifyRegEmail(value) {
  $("#reg-email-error").textContent = "";
  try {
    const data = await api("/api/verify-email-otp", {
      method: "POST",
      body: JSON.stringify({
        challengeId: state.regEmailChallenge,
        otp: value,
      }),
    });
    state.regSmsChallenge = data.challengeId;
    $("#reg-mobile-display").textContent = state.regMobile;
    setupOtp("reg-sms-inputs", verifyRegSms);
    show("reg-sms");
  } catch (e) {
    if (e.code === "OTP_EXPIRED") {
      $("#reg-expired-email").textContent = state.regEmail;
      show("reg-email-expired");
    } else if (e.code === "MAX_ATTEMPTS") {
      toast("Maximum email OTP attempts reached.");
    } else {
      $("#reg-wrong-email").textContent = state.regEmail;
      $("#reg-wrong-attempts").textContent = e.attemptsLeft ?? 0;
      setupOtp("reg-wrong-email-inputs", verifyRegEmail);
      show("reg-email-wrong");
    }
  }
}

async function verifyRegSms(value) {
  $("#reg-sms-error").textContent = "";
  try {
    const data = await api("/api/verify-sms-otp", {
      method: "POST",
      body: JSON.stringify({ challengeId: state.regSmsChallenge, otp: value }),
    });
    state.regUserId = data.userId;
    show("mfa");
  } catch (e) {
    if (e.code === "MAX_ATTEMPTS") {
      $("#reg-max-mobile").textContent = state.regMobile;
      setupOtp("reg-max-sms-inputs", verifyRegSms);
      show("reg-sms-max");
    } else {
      $("#reg-wrong-mobile").textContent = state.regMobile;
      $("#reg-sms-attempts").textContent = e.attemptsLeft ?? 0;
      setupOtp("reg-wrong-sms-inputs", verifyRegSms);
      show("reg-sms-wrong");
    }
  }
}

$("#mfa-continue").onclick = async () => {
  try {
    const data = await api("/api/mfa/setup", {
      method: "POST",
      body: JSON.stringify({ userId: state.regUserId }),
    });
    state.mfaSetup = data;
    $("#qr").src = data.qrDataUrl;
    $("#setup-key").textContent = `Setup key: ${data.setupKey}`;
    show("auth-setup");
  } catch (e) {
    toast(e.error || "MFA setup failed.");
  }
};

$("#show-key").onclick = () => $("#setup-key").classList.toggle("hidden");

$("#auth-continue").onclick = () => {
  setupOtp("mfa-inputs", verifyMfa);
  show("mfa-verify");
};

async function verifyMfa(code) {
  try {
    const data = await api("/api/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ userId: state.regUserId, code }),
    });
    if (data.ok) show("success");
  } catch (e) {
    $("#mfa-error").textContent = e.error || "Invalid code. Please try again.";
    resetOtpInputs("mfa-inputs");
  }
}

$("#success-login").onclick = () => {
  $("#login-email").value = state.regEmail;
  show("login");
};

$("#logout").onclick = async () => {
  await api("/api/logout", { method: "POST" });
  show("login");
  toast("You have been logged out.");
};

$$("[data-back]").forEach((btn) => {
  btn.addEventListener("click", () => show(btn.dataset.back));
});

// Password rule indicators
$("#reg-password").addEventListener("input", (e) => {
  const p = e.target.value;
  $("#rule-length").style.opacity = p.length >= 8 ? "1" : ".45";
  $("#rule-upper").style.opacity = /[A-Z]/.test(p) ? "1" : ".45";
  $("#rule-number").style.opacity = /[0-9]/.test(p) ? "1" : ".45";
  $("#rule-special").style.opacity = /[^A-Za-z0-9]/.test(p) ? "1" : ".45";
});

// Initial route
(async () => {
  try {
    const me = await api("/api/me");
    if (me.authenticated) {
      $("#dashboard-user").textContent = `Welcome, ${me.user.fullName}.`;
      show("dashboard");
      return;
    }
  } catch {}
  setupOtp("login-otp-inputs", completeLoginOtp);
  show("login");
})();
