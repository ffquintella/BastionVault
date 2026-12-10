//! Extractors and handlers. A handler is an async function whose arguments
//! are extractors; every argument's extraction is *started* in argument
//! order before any is awaited, so the first one that takes the body owns
//! it (the property the `authz` witnesses rely on), and the first failure
//! answers the request.

use std::{future::Future, pin::Pin};

use futures_util::future::{ready, Ready};
use http::Method;

use super::{
    body::Payload,
    request::HttpRequest,
    response::{Error, HttpResponse, Responder},
};

/// A future that can cross the hyper connection task boundary.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// A value built from the request before the handler runs.
pub trait FromRequest: Sized {
    type Error: Into<Error>;
    type Future: Future<Output = Result<Self, Self::Error>> + Send + 'static;

    /// Start extracting. Runs synchronously, in argument order; anything
    /// that needs the body takes it from `payload` here.
    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future;

    /// Extract from the request alone, with no body.
    fn extract(req: &HttpRequest) -> Self::Future {
        Self::from_request(req, &mut Payload::None)
    }
}

impl FromRequest for HttpRequest {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        ready(Ok(req.clone()))
    }
}

impl FromRequest for Method {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        ready(Ok(req.method().clone()))
    }
}

impl FromRequest for () {
    type Error = Error;
    type Future = Ready<Result<Self, Error>>;

    fn from_request(_req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        ready(Ok(()))
    }
}

/// An async function usable as a route handler for argument tuple `Args`.
pub trait Handler<Args>: Clone + Send + Sync + 'static {
    type Output;
    type Future: Future<Output = Self::Output> + Send;

    fn call(&self, args: Args) -> Self::Future;
}

macro_rules! tuple_impls {
    ($($T:ident $f:ident),*) => {
        impl<Func, Fut, $($T,)*> Handler<($($T,)*)> for Func
        where
            Func: Fn($($T),*) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future + Send,
        {
            type Output = Fut::Output;
            type Future = Fut;

            #[allow(non_snake_case)]
            fn call(&self, ($($T,)*): ($($T,)*)) -> Self::Future {
                (self)($($T),*)
            }
        }

        impl<$($T: FromRequest + Send + 'static,)*> FromRequest for ($($T,)*) {
            type Error = Error;
            type Future = BoxFuture<Result<Self, Error>>;

            #[allow(unused_variables)]
            fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
                $(let $f = $T::from_request(req, payload);)*
                Box::pin(async move {
                    $(let $f = async move { $f.await.map_err(Into::<Error>::into) };)*
                    futures_util::try_join!($($f),*)
                })
            }
        }
    };
}

tuple_impls!(A a);
tuple_impls!(A a, B b);
tuple_impls!(A a, B b, C c);
tuple_impls!(A a, B b, C c, D d);
tuple_impls!(A a, B b, C c, D d, E e);
tuple_impls!(A a, B b, C c, D d, E e, F f);
tuple_impls!(A a, B b, C c, D d, E e, F f, G g);
tuple_impls!(A a, B b, C c, D d, E e, F f, G g, H h);

impl<Func, Fut> Handler<()> for Func
where
    Func: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future + Send,
{
    type Output = Fut::Output;
    type Future = Fut;

    fn call(&self, _args: ()) -> Self::Future {
        (self)()
    }
}

/// A handler bound to its extractors: request and body in, response out.
pub(crate) type BoxedHandler = std::sync::Arc<dyn Fn(HttpRequest, Payload) -> BoxFuture<HttpResponse> + Send + Sync>;

pub(crate) fn boxed_handler<H, Args>(handler: H) -> BoxedHandler
where
    H: Handler<Args>,
    Args: FromRequest + Send + 'static,
    H::Output: Responder + 'static,
{
    std::sync::Arc::new(move |req: HttpRequest, mut payload: Payload| {
        let handler = handler.clone();
        let args = Args::from_request(&req, &mut payload);
        Box::pin(async move {
            let args = match args.await {
                Ok(args) => args,
                Err(err) => return HttpResponse::from_error(err),
            };
            handler.call(args).await.respond_to(&req)
        })
    })
}
