(() => {
  const authForm = document.querySelector("#auth-form");
  const authToggle = document.querySelector("#auth-toggle");
  const authTitle = document.querySelector("#auth-title");
  const authSubmit = document.querySelector("#auth-submit");
  const authFeedback = document.querySelector("#auth-feedback");
  const bookingForm = document.querySelector("#booking-form");
  const bookingFeedback = document.querySelector("#booking-feedback");
  const authPrompt = document.querySelector("#auth-prompt");
  const signedInCard = document.querySelector("#signed-in-card");
  const signedInName = document.querySelector("#signed-in-name");
  const userAvatar = document.querySelector("#user-avatar");
  const appointmentsList = document.querySelector("#appointments-list");
  const emptyState = document.querySelector("#empty-state");
  const emptyTitle = document.querySelector("#empty-title");
  const emptyDescription = document.querySelector("#empty-description");
  const emptyLink = document.querySelector("#empty-link");
  const appointmentCount = document.querySelector("#appointment-count");
  const appointmentsSubtitle = document.querySelector("#appointments-subtitle");
  const logoutButton = document.querySelector("#logout-button");
  const toast = document.querySelector("#toast");
  const passwordInput = document.querySelector("#password");

  let registering = false;
  let username = "";
  let toastTimer;

  function showFeedback(element, message, success = false) {
    element.textContent = message;
    element.classList.toggle("success", success);
    element.classList.remove("hidden");
  }

  function clearFeedback(element) {
    element.textContent = "";
    element.classList.add("hidden");
    element.classList.remove("success");
  }

  function notify(message, isError = false) {
    toast.textContent = message;
    toast.classList.toggle("error", isError);
    toast.classList.remove("hidden");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.add("hidden"), 3600);
  }

  async function api(url, options = {}) {
    const response = await fetch(url, {
      credentials: "same-origin",
      ...options,
      headers: {
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "Something went wrong. Please try again.");
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function setAuthMode(createAccount) {
    registering = createAccount;
    authTitle.textContent = createAccount ? "Create your account" : "Sign in to continue";
    authSubmit.innerHTML = `${createAccount ? "Create account" : "Sign in"} <span aria-hidden="true">→</span>`;
    authToggle.textContent = createAccount ? "I have an account" : "Create account";
    passwordInput.autocomplete = createAccount ? "new-password" : "current-password";
    clearFeedback(authFeedback);
  }

  function displayDate(slot) {
    const date = new Date(slot);
    if (Number.isNaN(date.getTime())) return { month: "TBD", day: "–", full: slot };
    return {
      month: new Intl.DateTimeFormat(undefined, { month: "short" }).format(date),
      day: new Intl.DateTimeFormat(undefined, { day: "2-digit" }).format(date),
      full: new Intl.DateTimeFormat(undefined, {
        weekday: "short",
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      }).format(date),
    };
  }

  function renderAppointments(appointments) {
    appointmentsList.querySelectorAll(".appointment-item").forEach((item) => item.remove());
    appointmentCount.textContent = String(appointments.length);
    emptyState.classList.toggle("hidden", appointments.length > 0);
    appointmentsSubtitle.textContent = appointments.length
      ? `${appointments.length} ${appointments.length === 1 ? "appointment" : "appointments"} on your schedule.`
      : "Your plans, right where you need them.";

    appointments.forEach((appointment) => {
      const date = displayDate(appointment.slot);
      const item = document.createElement("article");
      item.className = "appointment-item";

      const dateTile = document.createElement("div");
      dateTile.className = "date-tile";
      const month = document.createElement("span");
      month.textContent = date.month;
      const day = document.createElement("span");
      day.textContent = date.day;
      dateTile.append(month, day);

      const info = document.createElement("div");
      info.className = "appointment-info";
      const service = document.createElement("strong");
      service.textContent = appointment.service;
      const dateText = document.createElement("span");
      dateText.textContent = date.full;
      info.append(service, dateText);

      const cancel = document.createElement("button");
      cancel.className = "cancel-button";
      cancel.type = "button";
      cancel.textContent = "Cancel";
      cancel.setAttribute("aria-label", `Cancel ${appointment.service} appointment`);
      cancel.addEventListener("click", () => cancelAppointment(appointment.id, cancel));

      item.append(dateTile, info, cancel);
      appointmentsList.append(item);
    });
  }

  async function loadAppointments() {
    const data = await api("/appointments");
    renderAppointments(data.appointments);
  }

  function setSignedIn(name) {
    username = name;
    authForm.classList.add("hidden");
    authPrompt.classList.add("hidden");
    bookingForm.classList.remove("hidden");
    signedInCard.classList.remove("hidden");
    logoutButton.classList.remove("hidden");
    signedInName.textContent = username;
    userAvatar.textContent = username.trim().charAt(0).toUpperCase() || "S";
    emptyTitle.textContent = "A little room for something good.";
    emptyDescription.textContent = "Your next appointment will show up here.";
    emptyLink.classList.add("hidden");
    loadAppointments().catch((error) => notify(error.message, true));
  }

  function setSignedOut() {
    username = "";
    authForm.classList.remove("hidden");
    authPrompt.classList.remove("hidden");
    bookingForm.classList.add("hidden");
    signedInCard.classList.add("hidden");
    logoutButton.classList.add("hidden");
    emptyTitle.textContent = "A little room for something good.";
    emptyDescription.textContent = "Sign in to see your upcoming appointments here.";
    emptyLink.classList.remove("hidden");
    renderAppointments([]);
    setAuthMode(false);
  }

  async function cancelAppointment(id, button) {
    button.disabled = true;
    try {
      await api(`/appointments/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadAppointments();
      notify("Appointment cancelled.");
    } catch (error) {
      notify(error.message, true);
      button.disabled = false;
    }
  }

  authToggle.addEventListener("click", () => setAuthMode(!registering));

  authForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearFeedback(authFeedback);
    const formData = new FormData(authForm);
    const credentials = {
      username: String(formData.get("username")).trim(),
      password: String(formData.get("password")),
    };
    authSubmit.disabled = true;
    try {
      if (registering) {
        await api("/register", { method: "POST", body: JSON.stringify(credentials) });
      }
      const data = await api("/login", { method: "POST", body: JSON.stringify(credentials) });
      authForm.reset();
      setSignedIn(data.username);
      notify(registering ? "Your account is ready. Welcome to SecureBook!" : "Welcome back.");
      setAuthMode(false);
    } catch (error) {
      showFeedback(authFeedback, error.message);
    } finally {
      authSubmit.disabled = false;
    }
  });

  bookingForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearFeedback(bookingFeedback);
    const formData = new FormData(bookingForm);
    const slot = String(formData.get("slot"));
    const selectedDate = new Date(slot);
    if (selectedDate.getTime() < Date.now()) {
      showFeedback(bookingFeedback, "Choose a time in the future.");
      return;
    }

    const submit = bookingForm.querySelector('button[type="submit"]');
    submit.disabled = true;
    try {
      await api("/appointments", {
        method: "POST",
        body: JSON.stringify({
          slot: selectedDate.toISOString(),
          service: String(formData.get("service")),
        }),
      });
      bookingForm.reset();
      await loadAppointments();
      notify("Your appointment is booked. See you then!");
    } catch (error) {
      showFeedback(
        bookingFeedback,
        error.status === 409 ? "That time was just taken. Please choose another." : error.message,
      );
    } finally {
      submit.disabled = false;
    }
  });

  logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;
    try {
      await api("/logout", { method: "POST" });
      setSignedOut();
      notify("You have been signed out.");
    } catch (error) {
      notify(error.message, true);
    } finally {
      logoutButton.disabled = false;
    }
  });

  emptyState.classList.remove("hidden");
  api("/me")
    .then((user) => setSignedIn(user.username))
    .catch((error) => {
      if (error.status === 401) {
        setSignedOut();
      } else {
        showFeedback(authFeedback, error.message);
      }
    });
})();
