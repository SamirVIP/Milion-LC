self.addEventListener('push', e => {
  let d = {}; try { d = e.data.json() } catch {}
  e.waitUntil(self.registration.showNotification(d.title || 'LinkScan', { body: d.body || '', tag: d.tag, data: { url: d.url || '/' }, icon: '/icon.svg', badge: '/icon.svg' }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close(); const u = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(l => { for (const c of l) { if ('focus' in c) { c.navigate(u); return c.focus() } } return clients.openWindow(u) }));
});
