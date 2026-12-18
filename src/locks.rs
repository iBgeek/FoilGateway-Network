use std::any::Any;
use std::cell::RefCell;
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub fn mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Held {
    lock: usize,
    count: usize,
    data: usize,
    guard: Box<dyn Any>,
}

thread_local! {
    static HELD: RefCell<Vec<Held>> = const { RefCell::new(Vec::new()) };
}

pub struct Read<'a, T> {
    lock: &'a RwLock<T>,
    data: *const T,
}

impl<T> std::ops::Deref for Read<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.data }
    }
}

impl<T> Drop for Read<'_, T> {
    fn drop(&mut self) {
        let key = self.lock as *const RwLock<T> as usize;
        let last = HELD.with(|h| {
            let mut h = h.borrow_mut();
            let i = h.iter().position(|e| e.lock == key)?;
            h[i].count -= 1;
            (h[i].count == 0).then(|| h.swap_remove(i).guard)
        });
        drop(last);
    }
}

pub fn read_lock<T: 'static>(m: &RwLock<T>) -> Read<'_, T> {
    let key = m as *const RwLock<T> as usize;
    let held = HELD.with(|h| {
        let mut h = h.borrow_mut();
        h.iter_mut().find(|e| e.lock == key).map(|e| {
            e.count += 1;
            e.data
        })
    });
    let data = match held {
        Some(d) => d,
        None => {
            let g = m.read().unwrap_or_else(|e| e.into_inner());
            let data = &*g as *const T as usize;
            let g: RwLockReadGuard<'static, T> = unsafe { std::mem::transmute(g) };
            HELD.with(|h| h.borrow_mut().push(Held { lock: key, count: 1, data, guard: Box::new(g) }));
            data
        }
    };
    Read { lock: m, data: data as *const T }
}

pub fn holds_read<T>(m: &RwLock<T>) -> bool {
    let key = m as *const RwLock<T> as usize;
    HELD.with(|h| h.borrow().iter().any(|e| e.lock == key))
}

pub fn write_lock<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    debug_assert!(!holds_read(m), "write_lock on a lock this thread is reading: that waits forever");
    m.write().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn a_nested_read_never_waits_behind_a_writer() {
        let l = Arc::new(RwLock::new(1u32));
        let outer = read_lock(&l);
        let w = l.clone();
        let writer = std::thread::spawn(move || *write_lock(&w) += 1);
        std::thread::sleep(Duration::from_millis(100));
        let inner = read_lock(&l);
        assert_eq!(*inner + *outer, 2);
        drop(outer);
        assert_eq!(*inner, 1);
        assert!(holds_read(&l));
        drop(inner);
        assert!(!holds_read(&l));
        writer.join().unwrap();
        assert_eq!(*read_lock(&l), 2);
    }
}
