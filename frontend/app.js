(() => {
  const apiBaseUrl = window.SECUREBOOK_API_BASE_URL.replace(/\/+$/, "");
  const healthLink = document.querySelector("#health-link");
  healthLink.href = `${apiBaseUrl}/health`;

  const authForm = document.querySelector("#auth-form");
  const authToggle = document.querySelector("#auth-toggle");
  const authTitle = document.querySelector("#auth-title");
  const authSubmit = document.querySelector("#auth-submit");
  const authFeedback = document.querySelector("#auth-feedback");
  const signupEmailField = document.querySelector("#signup-email-field");
  const signupEmailInput = document.querySelector("#signup-email");
  const bookingForm = document.querySelector("#booking-form");
  const bookingFeedback = document.querySelector("#booking-feedback");
  const bookingAlternatives = document.querySelector("#booking-alternatives");
  const assistantCard = document.querySelector("#assistant-card");
  const assistantOpen = document.querySelector("#assistant-open");
  const assistantDialog = document.querySelector("#assistant-dialog");
  const assistantClose = document.querySelector("#assistant-close");
  const assistantNewChat = document.querySelector("#assistant-new-chat");
  const assistantForm = document.querySelector("#assistant-form");
  const assistantInput = document.querySelector("#assistant-message");
  const assistantSubmit = document.querySelector("#assistant-submit");
  const assistantChat = document.querySelector("#assistant-chat");
  const assistantQuickPrompts = document.querySelector("#assistant-quick-prompts");
  const remindersPanel = document.querySelector("#reminders");
  const authPrompt = document.querySelector("#auth-prompt");
  const signedInCard = document.querySelector("#signed-in-card");
  const signedInName = document.querySelector("#signed-in-name");
  const emailSettingsForm = document.querySelector("#email-settings-form");
  const accountEmailInput = document.querySelector("#account-email");
  const emailSettingsSubmit = document.querySelector("#email-settings-submit");
  const emailFeedback = document.querySelector("#email-feedback");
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
  let csrfToken = "";
  let toastTimer;
  let assistantConversation = [];
  let pendingAssistantBooking = null;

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
    const method = (options.method || "GET").toUpperCase();
    const csrfHeaders =
      ["POST", "PUT", "PATCH", "DELETE"].includes(method)
        ? { "X-CSRF-Token": csrfToken }
        : {};
    const response = await fetch(`${apiBaseUrl}${url}`, {
      credentials: "include",
      ...options,
      headers: {
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...csrfHeaders,
        ...options.headers,
      },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "Something went wrong. Please try again.");
      error.status = response.status;
      error.details = data;
      throw error;
    }
    return data;
  }

  const csrfReady = api("/csrf")
    .then((data) => {
      csrfToken = data.csrf_token;
      return true;
    })
    .catch((error) => {
      notify(`Could not establish a secure session: ${error.message}`, true);
      return false;
    });

  function setAuthMode(createAccount) {
    registering = createAccount;
    signupEmailField.classList.toggle("hidden", !createAccount);
    signupEmailInput.required = createAccount;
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

  function calendarTimestamp(date) {
    return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  }

  function escapeCalendarText(value) {
    return String(value)
      .replace(/\\/g, "\\\\")
      .replace(/\r?\n/g, "\\n")
      .replace(/,/g, "\\,")
      .replace(/;/g, "\\;");
  }

  function downloadCalendarFile(appointment, startsAt, endsAt) {
    const contents = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//SecureBook//Appointments//EN",
      "BEGIN:VEVENT",
      `UID:${appointment.id}@securebook`,
      `DTSTAMP:${calendarTimestamp(new Date())}`,
      `DTSTART:${calendarTimestamp(startsAt)}`,
      `DTEND:${calendarTimestamp(endsAt)}`,
      `SUMMARY:${escapeCalendarText(appointment.service)}`,
      "DESCRIPTION:Booked with SecureBook",
      "END:VEVENT",
      "END:VCALENDAR",
      "",
    ].join("\r\n");
    const file = new Blob([contents], { type: "text/calendar;charset=utf-8" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(file);
    link.download = `securebook-appointment-${appointment.id}.ics`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
  }

  function createCalendarMenu(appointment) {
    const startsAt = new Date(appointment.slot);
    if (Number.isNaN(startsAt.getTime())) return null;
    const endsAt = new Date(startsAt.getTime() + 30 * 60 * 1000);
    const title = `${appointment.service} appointment`;
    const description = "Booked with SecureBook";
    const googleUrl = new URL("https://calendar.google.com/calendar/render");
    googleUrl.search = new URLSearchParams({
      action: "TEMPLATE",
      text: title,
      dates: `${calendarTimestamp(startsAt)}/${calendarTimestamp(endsAt)}`,
      details: description,
    });
    const outlookUrl = new URL("https://outlook.live.com/calendar/0/deeplink/compose");
    outlookUrl.search = new URLSearchParams({
      subject: title,
      startdt: startsAt.toISOString(),
      enddt: endsAt.toISOString(),
      body: description,
    });

    const menu = document.createElement("details");
    menu.className = "calendar-menu";
    const summary = document.createElement("summary");
    summary.textContent = "Add to calendar";
    const links = document.createElement("div");
    links.className = "calendar-menu-options";
    [
      { label: "Google Calendar", href: googleUrl.href },
      { label: "Outlook", href: outlookUrl.href },
    ].forEach(({ label, href }) => {
      const link = document.createElement("a");
      link.textContent = label;
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      links.append(link);
    });
    const download = document.createElement("button");
    download.type = "button";
    download.textContent = "Download .ics";
    download.addEventListener("click", () => {
      downloadCalendarFile(appointment, startsAt, endsAt);
      menu.open = false;
    });
    links.append(download);
    menu.append(summary, links);
    return menu;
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

      const actions = document.createElement("div");
      actions.className = "appointment-actions";
      const calendarMenu = createCalendarMenu(appointment);
      if (calendarMenu) actions.append(calendarMenu);
      actions.append(cancel);
      item.append(dateTile, info, actions);
      appointmentsList.append(item);
    });
  }

  function localDateTimeValue(slot) {
    const date = new Date(slot);
    if (Number.isNaN(date.getTime())) return "";
    const pad = (value) => String(value).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function appendChatMessage(role, text, pending = false) {
    const row = document.createElement("div");
    row.className = `chat-message ${role}${pending ? " pending" : ""}`;
    const bubble = document.createElement("div");
    bubble.className = "chat-bubble";
    if (pending) {
      bubble.setAttribute("role", "status");
      bubble.setAttribute("aria-label", text);
      const sparkle = document.createElement("span");
      sparkle.className = "assistant-loading-sparkle";
      sparkle.setAttribute("aria-hidden", "true");
      sparkle.textContent = "✦";
      const label = document.createElement("span");
      label.textContent = text.replace(/…$/, "");
      const dots = document.createElement("span");
      dots.className = "assistant-loading-dots";
      dots.setAttribute("aria-hidden", "true");
      for (let index = 0; index < 3; index += 1) {
        dots.append(document.createElement("span"));
      }
      bubble.append(sparkle, label, dots);
    } else {
      bubble.textContent = text;
    }
    row.append(bubble);
    assistantChat.append(row);
    assistantChat.scrollTop = assistantChat.scrollHeight;
    return row;
  }

  function addAssistantMessage(text) {
    assistantConversation.push({ role: "assistant", content: text });
    return appendChatMessage("assistant", text);
  }

  function resetAssistantConversation() {
    assistantConversation = [];
    pendingAssistantBooking = null;
    assistantChat.replaceChildren();
    const greeting = "Hi! Tell me what you need, even if you only know part of it. I’ll ask one question at a time and show you a booking to confirm.";
    assistantConversation.push({ role: "assistant", content: greeting });
    appendChatMessage("assistant", greeting);
    assistantQuickPrompts.classList.remove("hidden");
  }

  function formatBookingTime(booking) {
    const date = new Date(`${booking.date}T${booking.time}`);
    if (Number.isNaN(date.getTime())) return `${booking.date} at ${booking.time}`;
    return new Intl.DateTimeFormat(undefined, {
      weekday: "long",
      month: "long",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    }).format(date);
  }

  function showBookingConfirmation(row, booking) {
    pendingAssistantBooking = booking;
    const card = document.createElement("div");
    card.className = "assistant-booking-card";
    const heading = document.createElement("strong");
    heading.textContent = "Your visit, ready to review";
    const details = document.createElement("p");
    details.textContent = `${booking.service} · ${formatBookingTime(booking)}`;
    const actions = document.createElement("div");
    actions.className = "assistant-booking-actions";

    const confirm = document.createElement("button");
    confirm.className = "button button-primary";
    confirm.type = "button";
    confirm.textContent = "Confirm booking";
    confirm.addEventListener("click", () => confirmAssistantBooking(booking, confirm));

    const change = document.createElement("button");
    change.className = "button button-quiet";
    change.type = "button";
    change.textContent = "Keep chatting";
    change.addEventListener("click", () => {
      pendingAssistantBooking = null;
      addAssistantMessage("No problem. Tell me what you’d like to change.");
      assistantInput.focus();
    });

    actions.append(confirm, change);
    card.append(heading, details, actions);
    row.querySelector(".chat-bubble").append(card);
    assistantChat.scrollTop = assistantChat.scrollHeight;
  }

  function bookingFromSlot(slot, service) {
    const date = new Date(slot);
    if (Number.isNaN(date.getTime())) return null;
    const pad = (value) => String(value).padStart(2, "0");
    return {
      service,
      date: `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`,
      time: `${pad(date.getHours())}:${pad(date.getMinutes())}`,
    };
  }

  function showConflictOptions(error, booking) {
    const row = addAssistantMessage("That time was just taken. Here are a few nearby openings to choose from:");
    const options = document.createElement("div");
    options.className = "assistant-options";
    error.details.suggestions.forEach((slot) => {
      const option = bookingFromSlot(slot, booking.service);
      if (!option) return;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "assistant-option";
      button.textContent = formatBookingTime(option);
      button.addEventListener("click", () => {
        const confirmation = addAssistantMessage("I found another time. Please review it before I book.");
        showBookingConfirmation(confirmation, option);
      });
      options.append(button);
    });
    row.querySelector(".chat-bubble").append(options);
    assistantChat.scrollTop = assistantChat.scrollHeight;
  }

  async function confirmAssistantBooking(booking, button) {
    const localDate = new Date(`${booking.date}T${booking.time}`);
    if (Number.isNaN(localDate.getTime()) || localDate.getTime() <= Date.now()) {
      pendingAssistantBooking = null;
      addAssistantMessage("That time has passed. Tell me a future date and time, and I’ll update the booking.");
      return;
    }

    button.disabled = true;
    try {
      await api("/appointments", {
        method: "POST",
        body: JSON.stringify({
          slot: localDate.toISOString(),
          service: booking.service,
        }),
      });
    } catch (error) {
      if (error.status === 409 && Array.isArray(error.details.suggestions) && error.details.suggestions.length) {
        button.disabled = true;
        showConflictOptions(error, booking);
      } else {
        addAssistantMessage(error.message);
        button.disabled = false;
      }
      return;
    }

    pendingAssistantBooking = null;
    appendChatMessage("assistant", `You’re all set! Your ${booking.service} is booked for ${formatBookingTime(booking)}.`);
    assistantConversation = [];
    try {
      await Promise.all([loadAppointments(), loadReminders()]);
    } catch (error) {
      notify(`Booked successfully, but the schedule could not refresh: ${error.message}`, true);
    }
  }

  async function loadReminders() {
    const data = await api("/reminders");
    remindersPanel.replaceChildren();
    remindersPanel.classList.toggle("hidden", data.reminders.length === 0);
    if (!data.reminders.length) return;
    const heading = document.createElement("strong");
    heading.textContent = "Coming up in the next 24 hours";
    const list = document.createElement("ul");
    data.reminders.forEach((reminder) => {
      const item = document.createElement("li");
      item.textContent = reminder.summary;
      list.append(item);
    });
    remindersPanel.append(heading, list);
  }

  async function loadAppointments() {
    const data = await api("/appointments");
    renderAppointments(data.appointments);
  }

  function setSignedIn(name, email) {
    username = name;
    authForm.classList.add("hidden");
    authPrompt.classList.add("hidden");
    assistantCard.classList.remove("hidden");
    bookingForm.classList.remove("hidden");
    signedInCard.classList.remove("hidden");
    logoutButton.classList.remove("hidden");
    signedInName.textContent = username;
    accountEmailInput.value = email || "";
    emailSettingsForm.classList.remove("hidden");
    userAvatar.textContent = username.trim().charAt(0).toUpperCase() || "S";
    emptyTitle.textContent = "A little room for something good.";
    emptyDescription.textContent = "Your next appointment will show up here.";
    emptyLink.classList.add("hidden");
    loadAppointments().catch((error) => notify(error.message, true));
    loadReminders().catch((error) => notify(error.message, true));
  }

  function setSignedOut() {
    username = "";
    authForm.classList.remove("hidden");
    authPrompt.classList.remove("hidden");
    assistantCard.classList.add("hidden");
    bookingForm.classList.add("hidden");
    signedInCard.classList.add("hidden");
    emailSettingsForm.classList.add("hidden");
    emailSettingsForm.reset();
    clearFeedback(emailFeedback);
    logoutButton.classList.add("hidden");
    emptyTitle.textContent = "A little room for something good.";
    emptyDescription.textContent = "Sign in to see your upcoming appointments here.";
    emptyLink.classList.remove("hidden");
    renderAppointments([]);
    remindersPanel.replaceChildren();
    remindersPanel.classList.add("hidden");
    bookingAlternatives.replaceChildren();
    bookingAlternatives.classList.add("hidden");
    assistantConversation = [];
    pendingAssistantBooking = null;
    assistantChat.replaceChildren();
    assistantQuickPrompts.classList.remove("hidden");
    if (assistantDialog.open) assistantDialog.close();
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

  emailSettingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearFeedback(emailFeedback);
    emailSettingsSubmit.disabled = true;
    try {
      const data = await api("/me", {
        method: "PUT",
        body: JSON.stringify({ email: accountEmailInput.value.trim() }),
      });
      accountEmailInput.value = data.email;
      showFeedback(emailFeedback, "Email saved. Reminders will be sent 15 minutes before appointments.", true);
    } catch (error) {
      showFeedback(emailFeedback, error.message);
    } finally {
      emailSettingsSubmit.disabled = false;
    }
  });

  assistantOpen.addEventListener("click", () => {
    if (!assistantDialog.open) {
      try {
        if (typeof assistantDialog.showModal === "function") {
          assistantDialog.showModal();
        } else {
          assistantDialog.setAttribute("open", "");
        }
      } catch (error) {
        console.error("Could not open the booking assistant dialog", error);
        notify("The assistant window could not open. Refresh the page and try again.", true);
        return;
      }
    }
    if (!assistantConversation.length) resetAssistantConversation();
    assistantInput.focus();
  });

  assistantClose.addEventListener("click", () => assistantDialog.close());
  assistantDialog.addEventListener("click", (event) => {
    if (event.target === assistantDialog) assistantDialog.close();
  });
  assistantNewChat.addEventListener("click", resetAssistantConversation);
  assistantQuickPrompts.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-message]");
    if (!button) return;
    assistantInput.value = button.dataset.message;
    assistantForm.requestSubmit();
  });

  assistantForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = assistantInput.value.trim();
    if (!message) return;
    if (!assistantConversation.length) resetAssistantConversation();

    assistantConversation.push({ role: "user", content: message });
    appendChatMessage("user", message);
    assistantQuickPrompts.classList.add("hidden");
    assistantInput.value = "";
    assistantSubmit.disabled = true;
    const pending = appendChatMessage("assistant", "Let me gather the details…", true);
    try {
      const data = await api("/assistant", {
        method: "POST",
        body: JSON.stringify({
          conversation: assistantConversation,
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
        }),
      });
      pending.remove();
      const responseText = Array.isArray(data.summaries) && data.summaries.length
        ? `${data.response}\n${data.summaries.map((summary) => `• ${summary}`).join("\n")}`
        : data.response;
      const responseRow = addAssistantMessage(responseText);
      if (data.ready_to_confirm && data.booking) {
        showBookingConfirmation(responseRow, data.booking);
      }
    } catch (error) {
      pending.remove();
      addAssistantMessage(error.message);
    } finally {
      assistantSubmit.disabled = false;
      assistantInput.focus();
    }
  });

  authForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearFeedback(authFeedback);
    if (!(await csrfReady)) {
      showFeedback(authFeedback, "Refresh the page and try signing in again.");
      return;
    }
    const formData = new FormData(authForm);
    const credentials = {
      username: String(formData.get("username")).trim(),
      password: String(formData.get("password")),
    };
    if (registering) credentials.email = signupEmailInput.value.trim();
    authSubmit.disabled = true;
    try {
      if (registering) {
        await api("/register", { method: "POST", body: JSON.stringify(credentials) });
      }
      const data = await api("/login", { method: "POST", body: JSON.stringify(credentials) });
      csrfToken = data.csrf_token;
      authForm.reset();
      setSignedIn(data.username, data.email);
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
    bookingAlternatives.replaceChildren();
    bookingAlternatives.classList.add("hidden");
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
      if (error.status === 409 && Array.isArray(error.details.suggestions) && error.details.suggestions.length) {
        const heading = document.createElement("p");
        heading.textContent = "Nearby times that are currently open:";
        bookingAlternatives.append(heading);
        error.details.suggestions.forEach((slot) => {
          const button = document.createElement("button");
          button.type = "button";
          button.className = "assistant-option";
          button.textContent = new Date(slot).toLocaleString();
          button.addEventListener("click", () => {
            bookingForm.querySelector("#slot").value = localDateTimeValue(slot);
            showFeedback(bookingFeedback, "Review this time, then book to confirm.", true);
          });
          bookingAlternatives.append(button);
        });
        bookingAlternatives.classList.remove("hidden");
      }
    } finally {
      submit.disabled = false;
    }
  });

  logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;
    try {
      await api("/logout", { method: "POST" });
      csrfToken = "";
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
