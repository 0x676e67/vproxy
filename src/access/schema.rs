//! Wire constraints shared by policy records and management commands.

use utoipa::ToSchema;
use utoipa::openapi::{
    Ref,
    schema::{ArrayBuilder, ObjectBuilder, Type},
};

use super::{MAX_CONCURRENT, Protocol};

pub(crate) fn version<const VERSION: u8>() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .enum_values(Some([VERSION]))
}

pub(crate) fn fixed_revision<const REVISION: u64>() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .enum_values(Some([REVISION.to_string()]))
}

pub(crate) fn reference<T: ToSchema>() -> Ref {
    Ref::from_schema_name(T::name())
}

pub(crate) fn items<T: ToSchema, const MAX: usize>() -> ArrayBuilder {
    ArrayBuilder::new()
        .items(reference::<T>())
        .max_items(Some(MAX))
}

pub(crate) fn choices<T: ToSchema, const N: usize>() -> ArrayBuilder {
    items::<T, N>().unique_items(true)
}

pub(crate) fn protocols() -> ArrayBuilder {
    choices::<Protocol, { Protocol::ALL.len() }>()
}

pub(crate) fn concurrent_limit() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .minimum(Some(1))
        .maximum(Some(MAX_CONCURRENT))
}
