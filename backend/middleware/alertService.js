const nodemailer = require('nodemailer');
const Alert = require('../models/Alert');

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

const sendAlert = async ({ type, ip, endpoint, message, severity }) => {
  try {
    const alert = new Alert({
      type,
      ip,
      endpoint,
      message,
      severity,
      sent: false
    });

    if (transporter) {
      await transporter.sendMail({
        from: process.env.ALERT_EMAIL_USER,
        to: process.env.ALERT_EMAIL_TO,
        subject: `[SecureWatch Alert] ${severity.toUpperCase()} ${type}`,
        text: `Alert type: ${type}\nIP: ${ip}\nEndpoint: ${endpoint || 'N/A'}\nSeverity: ${severity}\nMessage: ${message}`
      });
      alert.sent = true;
    } else {
      console.log(`Alert: ${type} - ${message} (IP: ${ip}, endpoint: ${endpoint})`);
    }

    await alert.save();
    return alert;
  } catch (error) {
    console.error('Error sending security alert:', error);
  }
};

module.exports = { sendAlert };