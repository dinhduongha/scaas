// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'seller.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$TaxKnown {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxKnown);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxKnown()';
}


}

/// @nodoc
class $TaxKnownCopyWith<$Res>  {
$TaxKnownCopyWith(TaxKnown _, $Res Function(TaxKnown) __);
}


/// Adds pattern-matching-related methods to [TaxKnown].
extension TaxKnownPatterns on TaxKnown {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( TaxKnown_Exact value)?  exact,TResult Function( TaxKnown_Opened value)?  opened,TResult Function( TaxKnown_Bound value)?  bound,TResult Function( TaxKnown_Unknown value)?  unknown,required TResult orElse(),}){
final _that = this;
switch (_that) {
case TaxKnown_Exact() when exact != null:
return exact(_that);case TaxKnown_Opened() when opened != null:
return opened(_that);case TaxKnown_Bound() when bound != null:
return bound(_that);case TaxKnown_Unknown() when unknown != null:
return unknown(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( TaxKnown_Exact value)  exact,required TResult Function( TaxKnown_Opened value)  opened,required TResult Function( TaxKnown_Bound value)  bound,required TResult Function( TaxKnown_Unknown value)  unknown,}){
final _that = this;
switch (_that) {
case TaxKnown_Exact():
return exact(_that);case TaxKnown_Opened():
return opened(_that);case TaxKnown_Bound():
return bound(_that);case TaxKnown_Unknown():
return unknown(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( TaxKnown_Exact value)?  exact,TResult? Function( TaxKnown_Opened value)?  opened,TResult? Function( TaxKnown_Bound value)?  bound,TResult? Function( TaxKnown_Unknown value)?  unknown,}){
final _that = this;
switch (_that) {
case TaxKnown_Exact() when exact != null:
return exact(_that);case TaxKnown_Opened() when opened != null:
return opened(_that);case TaxKnown_Bound() when bound != null:
return bound(_that);case TaxKnown_Unknown() when unknown != null:
return unknown(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt tax)?  exact,TResult Function( BigInt tax)?  opened,TResult Function( BigInt least,  BigInt most)?  bound,TResult Function()?  unknown,required TResult orElse(),}) {final _that = this;
switch (_that) {
case TaxKnown_Exact() when exact != null:
return exact(_that.tax);case TaxKnown_Opened() when opened != null:
return opened(_that.tax);case TaxKnown_Bound() when bound != null:
return bound(_that.least,_that.most);case TaxKnown_Unknown() when unknown != null:
return unknown();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt tax)  exact,required TResult Function( BigInt tax)  opened,required TResult Function( BigInt least,  BigInt most)  bound,required TResult Function()  unknown,}) {final _that = this;
switch (_that) {
case TaxKnown_Exact():
return exact(_that.tax);case TaxKnown_Opened():
return opened(_that.tax);case TaxKnown_Bound():
return bound(_that.least,_that.most);case TaxKnown_Unknown():
return unknown();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt tax)?  exact,TResult? Function( BigInt tax)?  opened,TResult? Function( BigInt least,  BigInt most)?  bound,TResult? Function()?  unknown,}) {final _that = this;
switch (_that) {
case TaxKnown_Exact() when exact != null:
return exact(_that.tax);case TaxKnown_Opened() when opened != null:
return opened(_that.tax);case TaxKnown_Bound() when bound != null:
return bound(_that.least,_that.most);case TaxKnown_Unknown() when unknown != null:
return unknown();case _:
  return null;

}
}

}

/// @nodoc


class TaxKnown_Exact extends TaxKnown {
  const TaxKnown_Exact({required this.tax}): super._();
  

 final  BigInt tax;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$TaxKnown_ExactCopyWith<TaxKnown_Exact> get copyWith => _$TaxKnown_ExactCopyWithImpl<TaxKnown_Exact>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxKnown_Exact&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,tax);
}

@override
String toString() {
    return 'TaxKnown.exact(tax: $tax)';
}


}

/// @nodoc
abstract mixin class $TaxKnown_ExactCopyWith<$Res> implements $TaxKnownCopyWith<$Res> {
  factory $TaxKnown_ExactCopyWith(TaxKnown_Exact value, $Res Function(TaxKnown_Exact) _then) = _$TaxKnown_ExactCopyWithImpl;
@useResult
$Res call({
 BigInt tax
});




}
/// @nodoc
class _$TaxKnown_ExactCopyWithImpl<$Res>
    implements $TaxKnown_ExactCopyWith<$Res> {
  _$TaxKnown_ExactCopyWithImpl(this._self, this._then);

  final TaxKnown_Exact _self;
  final $Res Function(TaxKnown_Exact) _then;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? tax = null,}) {
  return _then(TaxKnown_Exact(
tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class TaxKnown_Opened extends TaxKnown {
  const TaxKnown_Opened({required this.tax}): super._();
  

 final  BigInt tax;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$TaxKnown_OpenedCopyWith<TaxKnown_Opened> get copyWith => _$TaxKnown_OpenedCopyWithImpl<TaxKnown_Opened>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxKnown_Opened&&(identical(other.tax, tax) || other.tax == tax));
}


@override
int get hashCode {
    return Object.hash(runtimeType,tax);
}

@override
String toString() {
    return 'TaxKnown.opened(tax: $tax)';
}


}

/// @nodoc
abstract mixin class $TaxKnown_OpenedCopyWith<$Res> implements $TaxKnownCopyWith<$Res> {
  factory $TaxKnown_OpenedCopyWith(TaxKnown_Opened value, $Res Function(TaxKnown_Opened) _then) = _$TaxKnown_OpenedCopyWithImpl;
@useResult
$Res call({
 BigInt tax
});




}
/// @nodoc
class _$TaxKnown_OpenedCopyWithImpl<$Res>
    implements $TaxKnown_OpenedCopyWith<$Res> {
  _$TaxKnown_OpenedCopyWithImpl(this._self, this._then);

  final TaxKnown_Opened _self;
  final $Res Function(TaxKnown_Opened) _then;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? tax = null,}) {
  return _then(TaxKnown_Opened(
tax: null == tax ? _self.tax : tax // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class TaxKnown_Bound extends TaxKnown {
  const TaxKnown_Bound({required this.least, required this.most}): super._();
  

 final  BigInt least;
 final  BigInt most;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$TaxKnown_BoundCopyWith<TaxKnown_Bound> get copyWith => _$TaxKnown_BoundCopyWithImpl<TaxKnown_Bound>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxKnown_Bound&&(identical(other.least, least) || other.least == least)&&(identical(other.most, most) || other.most == most));
}


@override
int get hashCode {
    return Object.hash(runtimeType,least,most);
}

@override
String toString() {
    return 'TaxKnown.bound(least: $least, most: $most)';
}


}

/// @nodoc
abstract mixin class $TaxKnown_BoundCopyWith<$Res> implements $TaxKnownCopyWith<$Res> {
  factory $TaxKnown_BoundCopyWith(TaxKnown_Bound value, $Res Function(TaxKnown_Bound) _then) = _$TaxKnown_BoundCopyWithImpl;
@useResult
$Res call({
 BigInt least, BigInt most
});




}
/// @nodoc
class _$TaxKnown_BoundCopyWithImpl<$Res>
    implements $TaxKnown_BoundCopyWith<$Res> {
  _$TaxKnown_BoundCopyWithImpl(this._self, this._then);

  final TaxKnown_Bound _self;
  final $Res Function(TaxKnown_Bound) _then;

/// Create a copy of TaxKnown
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? least = null,Object? most = null,}) {
  return _then(TaxKnown_Bound(
least: null == least ? _self.least : least // ignore: cast_nullable_to_non_nullable
as BigInt,most: null == most ? _self.most : most // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class TaxKnown_Unknown extends TaxKnown {
  const TaxKnown_Unknown(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxKnown_Unknown);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxKnown.unknown()';
}


}




// dart format on
