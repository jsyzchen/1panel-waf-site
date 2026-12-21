'use strict';

(function () {
  const form = document.getElementById('login-form');
  const userInput = document.getElementById('username');
  const passInput = document.getElementById('password');
  const rememberInput = document.getElementById('remember');
  const toggleBtn = document.getElementById('toggle-pass');
  const eyeOpen = toggleBtn.querySelector('.icon-eye-open');
  const eyeClosed = toggleBtn.querySelector('.icon-eye-closed');
  const capsHint = document.getElementById('caps-hint');
  const errBox = document.getElementById('login-error');
  const errText = document.getElementById('login-error-text');
  const submitBtn = document.getElementById('submit-btn');
  const submitText = document.getElementById('submit-text');

  function getSafeNext() {
    const params = new URLSearchParams(window.location.search);
    const next = (params.get('next') || '').trim();
    if (!next || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/login')) {
      return '/';
    }
    return next;
  }

  function showError(msg) {
    errText.textContent = msg || '登录失败，请稍后重试';
    errBox.hidden = false;
    errBox.classList.remove('shake');
    void errBox.offsetWidth;
    errBox.classList.add('shake');
  }

  function clearError() {
    errBox.hidden = true;
    errText.textContent = '';
  }

  function setLoading(loading) {
    submitBtn.disabled = loading;
    submitBtn.classList.toggle('is-loading', loading);
    submitText.textContent = loading ? '正在验证...' : '登录控制台';
  }

  // Toggle password visibility
  toggleBtn.addEventListener('click', function () {
    const isPass = passInput.type === 'password';
    passInput.type = isPass ? 'text' : 'password';
    eyeOpen.toggleAttribute('hidden', isPass);
    eyeClosed.toggleAttribute('hidden', !isPass);
    toggleBtn.setAttribute('aria-label', isPass ? '隐藏密码' : '显示密码');
    passInput.focus();
  });

  // Caps Lock indicator on password field
  function updateCapsHint(e) {
    if (typeof e.getModifierState === 'function') {
      capsHint.hidden = !e.getModifierState('CapsLock');
    }
  }
  passInput.addEventListener('keydown', updateCapsHint);
  passInput.addEventListener('keyup', updateCapsHint);
  passInput.addEventListener('blur', function () { capsHint.hidden = true; });

  userInput.addEventListener('input', clearError);
  passInput.addEventListener('input', clearError);

  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    clearError();

    const username = userInput.value.trim();
    const password = passInput.value;
    if (!username) {
      showError('请输入管理员账号');
      userInput.focus();
      return;
    }
    if (!password) {
      showError('请输入登录密码');
      passInput.focus();
      return;
    }

    setLoading(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          username: username,
          password: password,
          remember: !!rememberInput.checked,
        }),
      });
      let data = null;
      try { data = await res.json(); } catch (_) { /* ignore */ }
      if (!res.ok) {
        showError((data && data.error) || ('登录失败（HTTP ' + res.status + '）'));
        setLoading(false);
        passInput.select();
        passInput.focus();
        return;
      }
      submitText.textContent = '登录成功，正在进入...';
      window.location.replace(getSafeNext());
    } catch (_) {
      showError('无法连接到服务器，请检查网络或服务状态');
      setLoading(false);
    }
  });
})();
