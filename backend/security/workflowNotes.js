'use strict';

const { redactSensitiveText } = require('./redaction');

const MAX_WORKFLOW_NOTE_LENGTH = 2000;
const MAX_WORKFLOW_NOTES = 250;

function sanitizeWorkflowNote(note) {
  const source = note && typeof note === 'object' ? note : { text: note };
  const text = redactSensitiveText(String(source.text || '').trim())
    .slice(0, MAX_WORKFLOW_NOTE_LENGTH);

  return {
    id: String(source.id || ''),
    text,
    createdAt: source.createdAt || null,
    createdBy: redactSensitiveText(String(source.createdBy || 'system')).slice(0, 128)
  };
}

function sanitizeWorkflowNotes(notes) {
  if (!Array.isArray(notes)) {
    return [];
  }

  return notes
    .slice(0, MAX_WORKFLOW_NOTES)
    .map(sanitizeWorkflowNote)
    .filter(note => note.text.length > 0);
}

module.exports = {
  MAX_WORKFLOW_NOTE_LENGTH,
  MAX_WORKFLOW_NOTES,
  sanitizeWorkflowNote,
  sanitizeWorkflowNotes
};
