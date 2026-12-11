struct Queue<T> {
   messages: crossbeam_queue::ArrayQueue<T>,
   notify: tokio::sync::Notify,
   closed: std::sync::atomic::AtomicBool,
}

pub struct Sender<T> {
   queue: std::sync::Arc<Queue<T>>,
}

pub struct Receiver<T> {
   queue: std::sync::Arc<Queue<T>>,
}

pub fn bounded<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
   assert!(capacity > 0);
   let queue = std::sync::Arc::new(Queue {
      messages: crossbeam_queue::ArrayQueue::new(capacity),
      notify: tokio::sync::Notify::new(),
      closed: std::sync::atomic::AtomicBool::new(false),
   });
   (Sender { queue: queue.clone() }, Receiver { queue })
}

impl<T> Sender<T> {
   pub fn try_send(&self, message: T) -> bool {
      assert!(!self.queue.closed.load(std::sync::atomic::Ordering::Acquire), "Work queue receiver closed prematurely");
      let sent = self.queue.messages.push(message).is_ok();
      if sent {
         self.queue.notify.notify_one();
      }
      sent
   }
}

impl<T> Drop for Sender<T> {
   fn drop(&mut self) {
      self.queue.closed.store(true, std::sync::atomic::Ordering::Release);
      self.queue.notify.notify_one();
   }
}

impl<T> Receiver<T> {
   pub fn try_recv(&self) -> Option<T> {
      assert!(!self.queue.closed.load(std::sync::atomic::Ordering::Acquire), "Work queue sender closed prematurely");
      self.queue.messages.pop()
   }

   pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
      self.queue.notify.notified()
   }
}

impl<T> Drop for Receiver<T> {
   fn drop(&mut self) {
      self.queue.closed.store(true, std::sync::atomic::Ordering::Release);
   }
}
