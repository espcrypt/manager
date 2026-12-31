//! Something that more of them ask for at the same time is done once.

use anyhow::{Result, anyhow};
use futures_util::FutureExt;
use futures_util::future::{LocalBoxFuture, Shared};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

type Work<T> = Shared<LocalBoxFuture<'static, Result<T, Rc<anyhow::Error>>>>;

pub struct Once<T: Clone + 'static> {
    now: Rc<RefCell<Option<(u32, Work<T>)>>>,
    n: Cell<u32>,
}

impl<T: Clone + 'static> Default for Once<T> {
    fn default() -> Self {
        Once { now: Rc::default(), n: Cell::new(0) }
    }
}

impl<T: Clone + 'static> Once<T> {
    pub fn busy(&self) -> bool {
        self.now.borrow().is_some()
    }

    /// It goes on when nobody waits for it any more. Before anybody hears what
    /// came of it, it is over.
    pub async fn run(&self, f: impl Future<Output = Result<T>> + 'static) -> Result<T> {
        let known = self.now.borrow().as_ref().map(|(_, w)| w.clone());
        let work = known.unwrap_or_else(|| {
            let mine = self.n.get().wrapping_add(1);
            self.n.set(mine);
            let now = self.now.clone();
            let work = async move {
                let out = f.await.map_err(Rc::new);
                now.borrow_mut().take_if(|(n, _)| *n == mine);
                out
            };
            let work = work.boxed_local().shared();
            *self.now.borrow_mut() = Some((mine, work.clone()));
            spawn_local(work.clone().map(drop));
            work
        });
        work.await.map_err(|e| match e.downcast_ref::<crate::app::Refused>() {
            Some(r) => r.clone().into(),
            None => anyhow!("{e}"),
        })
    }
}
