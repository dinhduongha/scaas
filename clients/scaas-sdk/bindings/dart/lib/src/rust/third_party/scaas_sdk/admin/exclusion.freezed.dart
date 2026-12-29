// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'exclusion.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$AnonExclusion {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonExclusion);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'AnonExclusion()';
}


}

/// @nodoc
class $AnonExclusionCopyWith<$Res>  {
$AnonExclusionCopyWith(AnonExclusion _, $Res Function(AnonExclusion) __);
}


/// Adds pattern-matching-related methods to [AnonExclusion].
extension AnonExclusionPatterns on AnonExclusion {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( AnonExclusion_Direct value)?  direct,TResult Function( AnonExclusion_Router value)?  router,required TResult orElse(),}){
final _that = this;
switch (_that) {
case AnonExclusion_Direct() when direct != null:
return direct(_that);case AnonExclusion_Router() when router != null:
return router(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( AnonExclusion_Direct value)  direct,required TResult Function( AnonExclusion_Router value)  router,}){
final _that = this;
switch (_that) {
case AnonExclusion_Direct():
return direct(_that);case AnonExclusion_Router():
return router(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( AnonExclusion_Direct value)?  direct,TResult? Function( AnonExclusion_Router value)?  router,}){
final _that = this;
switch (_that) {
case AnonExclusion_Direct() when direct != null:
return direct(_that);case AnonExclusion_Router() when router != null:
return router(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( List<ReviewField> review,  NativeQuote quote)?  direct,TResult Function( ArcPrepared field0)?  router,required TResult orElse(),}) {final _that = this;
switch (_that) {
case AnonExclusion_Direct() when direct != null:
return direct(_that.review,_that.quote);case AnonExclusion_Router() when router != null:
return router(_that.field0);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( List<ReviewField> review,  NativeQuote quote)  direct,required TResult Function( ArcPrepared field0)  router,}) {final _that = this;
switch (_that) {
case AnonExclusion_Direct():
return direct(_that.review,_that.quote);case AnonExclusion_Router():
return router(_that.field0);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( List<ReviewField> review,  NativeQuote quote)?  direct,TResult? Function( ArcPrepared field0)?  router,}) {final _that = this;
switch (_that) {
case AnonExclusion_Direct() when direct != null:
return direct(_that.review,_that.quote);case AnonExclusion_Router() when router != null:
return router(_that.field0);case _:
  return null;

}
}

}

/// @nodoc


class AnonExclusion_Direct extends AnonExclusion {
  const AnonExclusion_Direct({required  List<ReviewField> review, required this.quote}): _review = review,super._();
  

 final  List<ReviewField> _review;
 List<ReviewField> get review {
  if (_review is EqualUnmodifiableListView) return _review;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_review);
}

 final  NativeQuote quote;

/// Create a copy of AnonExclusion
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonExclusion_DirectCopyWith<AnonExclusion_Direct> get copyWith => _$AnonExclusion_DirectCopyWithImpl<AnonExclusion_Direct>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonExclusion_Direct&&const DeepCollectionEquality().equals(other.review, _review)&&(identical(other.quote, quote) || other.quote == quote));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_review),quote);
}

@override
String toString() {
    return 'AnonExclusion.direct(review: $review, quote: $quote)';
}


}

/// @nodoc
abstract mixin class $AnonExclusion_DirectCopyWith<$Res> implements $AnonExclusionCopyWith<$Res> {
  factory $AnonExclusion_DirectCopyWith(AnonExclusion_Direct value, $Res Function(AnonExclusion_Direct) _then) = _$AnonExclusion_DirectCopyWithImpl;
@useResult
$Res call({
 List<ReviewField> review, NativeQuote quote
});




}
/// @nodoc
class _$AnonExclusion_DirectCopyWithImpl<$Res>
    implements $AnonExclusion_DirectCopyWith<$Res> {
  _$AnonExclusion_DirectCopyWithImpl(this._self, this._then);

  final AnonExclusion_Direct _self;
  final $Res Function(AnonExclusion_Direct) _then;

/// Create a copy of AnonExclusion
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? review = null,Object? quote = null,}) {
  return _then(AnonExclusion_Direct(
review: null == review ? _self._review : review // ignore: cast_nullable_to_non_nullable
as List<ReviewField>,quote: null == quote ? _self.quote : quote // ignore: cast_nullable_to_non_nullable
as NativeQuote,
  ));
}


}

/// @nodoc


class AnonExclusion_Router extends AnonExclusion {
  const AnonExclusion_Router(this.field0): super._();
  

 final  ArcPrepared field0;

/// Create a copy of AnonExclusion
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$AnonExclusion_RouterCopyWith<AnonExclusion_Router> get copyWith => _$AnonExclusion_RouterCopyWithImpl<AnonExclusion_Router>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is AnonExclusion_Router&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'AnonExclusion.router(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $AnonExclusion_RouterCopyWith<$Res> implements $AnonExclusionCopyWith<$Res> {
  factory $AnonExclusion_RouterCopyWith(AnonExclusion_Router value, $Res Function(AnonExclusion_Router) _then) = _$AnonExclusion_RouterCopyWithImpl;
@useResult
$Res call({
 ArcPrepared field0
});




}
/// @nodoc
class _$AnonExclusion_RouterCopyWithImpl<$Res>
    implements $AnonExclusion_RouterCopyWith<$Res> {
  _$AnonExclusion_RouterCopyWithImpl(this._self, this._then);

  final AnonExclusion_Router _self;
  final $Res Function(AnonExclusion_Router) _then;

/// Create a copy of AnonExclusion
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(AnonExclusion_Router(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as ArcPrepared,
  ));
}


}

// dart format on
