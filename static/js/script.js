/* Client-side accessibility & interactive sample enhancements */
(() => {
  const form = document.getElementById('analyzer-form');
  if (!form) return;

  const messageInput = document.getElementById('message_text');
  const urlInput = document.getElementById('url_text');
  const errorBanner = document.getElementById('form-error-banner');
  const errorText = document.getElementById('form-error-text');
  const clearButton = document.getElementById('clear-btn');
  const submitButton = document.getElementById('submit-btn');
  const announcer = document.getElementById('live-announcer');
  const sampleTriggers = document.querySelectorAll('.sample-trigger');

  const announce = (text) => {
    if (!announcer) return;
    announcer.textContent = '';
    setTimeout(() => {
      announcer.textContent = text;
    }, 50);
  };

  const setValidationError = (message) => {
    const hasError = Boolean(message);
    if (errorBanner && errorText) {
      errorText.textContent = message || '';
      errorBanner.classList.toggle('is-hidden', !hasError);
    }
    [messageInput, urlInput].forEach((field) => {
      if (!field) return;
      field.setAttribute('aria-invalid', hasError ? 'true' : 'false');
    });
  };

  const hasAnyInput = () => {
    const msg = messageInput ? messageInput.value.trim() : '';
    const url = urlInput ? urlInput.value.trim() : '';
    return Boolean(msg || url);
  };

  [messageInput, urlInput].forEach((field) => {
    if (!field) return;
    field.addEventListener('input', () => {
      if (hasAnyInput()) {
        setValidationError('');
      }
    });
  });

  form.addEventListener('submit', (event) => {
    if (!hasAnyInput()) {
      event.preventDefault();
      setValidationError(
        'Please paste a suspicious message, enter a website URL, or provide both before running an analysis.'
      );
      if (messageInput) {
        messageInput.focus();
      }
      return;
    }

    if (submitButton) {
      submitButton.disabled = true;
      submitButton.textContent = 'Analyzing...';
    }
  });

  if (clearButton) {
    clearButton.addEventListener('click', () => {
      if (messageInput) messageInput.value = '';
      if (urlInput) urlInput.value = '';
      const defaultRadio = document.getElementById('focus-all');
      if (defaultRadio) defaultRadio.checked = true;
      setValidationError('');
      announce('Analyzer inputs cleared.');
      if (messageInput) messageInput.focus();
    });
  }

  sampleTriggers.forEach((button) => {
    button.addEventListener('click', () => {
      const sampleMessage = button.dataset.message || '';
      const sampleUrl = button.dataset.url || '';
      const sampleFocus = button.dataset.focus || 'all';
      const sampleLabel = button.dataset.label || 'Sample';

      if (messageInput) messageInput.value = sampleMessage;
      if (urlInput) urlInput.value = sampleUrl;

      const focusRadio = form.querySelector(
        `input[name="focus_module"][value="${CSS.escape(sampleFocus)}"]`
      );
      if (focusRadio) {
        focusRadio.checked = true;
      }

      setValidationError('');
      announce(`${sampleLabel} loaded into analyzer. Press Analyze Risk to inspect.`);
      if (submitButton) submitButton.focus();
    });
  });
})();
