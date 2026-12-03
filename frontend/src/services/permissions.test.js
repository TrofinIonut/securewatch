import {
  canAccessRealtimeEvents,
  canAccessPage,
  canPerformAction
} from './permissions';

test('only analysts and administrators may subscribe to realtime incident events', () => {
  expect(canAccessRealtimeEvents('admin')).toBe(true);
  expect(canAccessRealtimeEvents('analyst')).toBe(true);
  expect(canAccessRealtimeEvents('viewer')).toBe(false);
  expect(canAccessRealtimeEvents(null)).toBe(false);
});

test('viewer dashboard permissions remain intact without realtime access', () => {
  expect(canAccessPage('viewer', 'dashboard')).toBe(true);
  expect(canAccessPage('viewer', 'incidents')).toBe(true);
  expect(canPerformAction('viewer', 'viewLogs')).toBe(true);
  expect(canPerformAction('viewer', 'runSimulator')).toBe(false);
});
