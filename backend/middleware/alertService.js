const nodemailer = require('nodemailer');
const Alert = require('../models/Alert');
const { logSafeError } = require('../security/safeError');
const { sanitizeAlertData } = require('../security/alertSanitizer');

const emailConfigured = Boolean(
  process.env.ALERT_EMAIL_HOST &&
  process.env.ALERT_EMAIL_USER &&
  process.env.ALERT_EMAIL_PASS &&
  process.env.ALERT_EMAIL_TO
);

let transporter = null;
if (emailConfigured) {
  transporter = nodemailer.createTransport({
    host: process.env.ALERT_EMAIL_HOST,
    port: parseInt(process.env.ALERT_EMAIL_PORT || '587', 10),
    secure: process.env.ALERT_EMAIL_SECURE === 'true',
    auth: {
      user: process.env.ALERT_EMAIL_USER,
      pass: process.env.ALERT_EMAIL_PASS
    }
  });
}

const sendAlert = async (input = {}) => {
  try {
    const safeAlert = sanitizeAlertData(input);
    const alert = new Alert({
      ...safeAlert,
      sent: false
    });

    if (transporter) {
      await transporter.sendMail({
        from: process.env.ALERT_EMAIL_USER,
        to: process.env.ALERT_EMAIL_TO,
        subject: `[SecureWatch Alert] ${safeAlert.severity.toUpperCase()} ${safeAlert.type}`,
        text: `Alert type: ${safeAlert.type}\nIP: ${safeAlert.ip}\nEndpoint: ${safeAlert.endpoint || 'N/A'}\nSeverity: ${safeAlert.severity}\nMessage: ${safeAlert.message}`
      });
      alert.sent = true;
    } else {
      console.log(`Alert: ${safeAlert.type} severity=${safeAlert.severity} ip=${safeAlert.ip} endpoint=${safeAlert.endpoint || 'N/A'}`);
    }

    await alert.save();
    return alert;
  } catch (error) {
    logSafeError('Error sending security alert', error);
  }
};

module.exports = { sendAlert };