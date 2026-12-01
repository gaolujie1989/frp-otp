'use strict';

function startQRImport(accept) {
  const open = document.getElementById('scan-otp');
  const dialog = document.getElementById('otp-scanner');
  const video = document.getElementById('otp-camera');
  const fileInput = document.getElementById('otp-qr-image');
  const restart = document.getElementById('restart-scan');
  const close = document.getElementById('close-scan');
  const notice = document.getElementById('scan-status');
  if (typeof jsQR !== 'function' || typeof dialog.showModal !== 'function') return;

  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  if (!context) return;

  const cameraAvailable = Boolean(navigator.mediaDevices?.getUserMedia);
  let session = 0;
  let timer;

  function report(message, kind = 'info') {
    notice.textContent = message;
    notice.dataset.kind = kind;
  }

  function stopCamera() {
    ++session;
    clearInterval(timer);
    video.srcObject?.getTracks().forEach(track => track.stop());
    video.srcObject = null;
    video.hidden = true;
    canvas.width = canvas.height = 0;
    restart.hidden = !cameraAvailable;
  }

  function closeScanner() {
    stopCamera();
    dialog.close();
  }

  function readQR(source, width, height, maxSize) {
    const scale = Math.min(1, maxSize / Math.max(width, height));
    const frameWidth = Math.max(1, Math.round(width * scale));
    const frameHeight = Math.max(1, Math.round(height * scale));
    if (canvas.width !== frameWidth) canvas.width = frameWidth;
    if (canvas.height !== frameHeight) canvas.height = frameHeight;
    context.drawImage(source, 0, 0, canvas.width, canvas.height);
    const frame = context.getImageData(0, 0, canvas.width, canvas.height);
    return jsQR(frame.data, frame.width, frame.height)?.data;
  }

  function importQR(text) {
    try {
      accept(text);
      closeScanner();
    } catch (error) {
      report(error.message, 'error');
    }
  }

  async function startCamera() {
    if (!cameraAvailable) {
      restart.hidden = true;
      report('当前浏览器无法开启摄像头，可以从二维码图片导入。');
      return;
    }
    stopCamera();
    const current = session;
    restart.hidden = true;
    report('正在申请摄像头权限…');
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 960 }, height: { ideal: 720 } },
      });
      if (current !== session || !dialog.open) {
        stream.getTracks().forEach(track => track.stop());
        return;
      }
      video.srcObject = stream;
      video.hidden = false;
      await video.play();
      if (current !== session || !dialog.open) return;
      report('将 OTP 二维码对准摄像头。');
      let last;
      timer = setInterval(() => {
        if (video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
        try {
          const text = readQR(video, video.videoWidth, video.videoHeight, 960);
          if (text === last) return;
          last = text;
          if (text !== undefined) importQR(text);
        } catch {
          stopCamera();
          report('无法读取摄像头画面，可以重试或从二维码图片导入。', 'error');
        }
      }, 160);
    } catch {
      if (current !== session || !dialog.open) return;
      stopCamera();
      report('无法开启摄像头，请检查权限，或从二维码图片导入。', 'error');
    }
  }

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files[0];
    fileInput.value = '';
    if (!file) return;
    stopCamera();
    const current = session;
    report('正在识别二维码图片…');
    let bitmap;
    try {
      bitmap = await createImageBitmap(file);
      if (current !== session || !dialog.open) return;
      const text = readQR(bitmap, bitmap.width, bitmap.height, 1600);
      if (text === undefined) {
        report('图片中未识别到二维码，请选择清晰的二维码图片。', 'error');
        return;
      }
      importQR(text);
    } catch {
      if (current === session && dialog.open) report('无法读取这张图片，请尝试 PNG 或 JPEG。', 'error');
    } finally {
      bitmap?.close();
      if (current === session) canvas.width = canvas.height = 0;
    }
  });

  open.addEventListener('click', () => {
    dialog.showModal();
    void startCamera();
  });
  restart.addEventListener('click', startCamera);
  close.addEventListener('click', closeScanner);
  dialog.addEventListener('cancel', stopCamera);
  window.addEventListener('pagehide', closeScanner);
  open.hidden = false;
}
