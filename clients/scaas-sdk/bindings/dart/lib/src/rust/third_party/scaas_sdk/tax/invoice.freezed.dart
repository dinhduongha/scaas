// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'invoice.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$TaxChoice {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxChoice);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxChoice()';
}


}

/// @nodoc
class $TaxChoiceCopyWith<$Res>  {
$TaxChoiceCopyWith(TaxChoice _, $Res Function(TaxChoice) __);
}


/// Adds pattern-matching-related methods to [TaxChoice].
extension TaxChoicePatterns on TaxChoice {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( TaxChoice_Class value)?  class_,TResult Function( TaxChoice_Untaxed value)?  untaxed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case TaxChoice_Class() when class_ != null:
return class_(_that);case TaxChoice_Untaxed() when untaxed != null:
return untaxed(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( TaxChoice_Class value)  class_,required TResult Function( TaxChoice_Untaxed value)  untaxed,}){
final _that = this;
switch (_that) {
case TaxChoice_Class():
return class_(_that);case TaxChoice_Untaxed():
return untaxed(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( TaxChoice_Class value)?  class_,TResult? Function( TaxChoice_Untaxed value)?  untaxed,}){
final _that = this;
switch (_that) {
case TaxChoice_Class() when class_ != null:
return class_(_that);case TaxChoice_Untaxed() when untaxed != null:
return untaxed(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( int id)?  class_,TResult Function()?  untaxed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case TaxChoice_Class() when class_ != null:
return class_(_that.id);case TaxChoice_Untaxed() when untaxed != null:
return untaxed();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( int id)  class_,required TResult Function()  untaxed,}) {final _that = this;
switch (_that) {
case TaxChoice_Class():
return class_(_that.id);case TaxChoice_Untaxed():
return untaxed();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( int id)?  class_,TResult? Function()?  untaxed,}) {final _that = this;
switch (_that) {
case TaxChoice_Class() when class_ != null:
return class_(_that.id);case TaxChoice_Untaxed() when untaxed != null:
return untaxed();case _:
  return null;

}
}

}

/// @nodoc


class TaxChoice_Class extends TaxChoice {
  const TaxChoice_Class({required this.id}): super._();
  

 final  int id;

/// Create a copy of TaxChoice
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$TaxChoice_ClassCopyWith<TaxChoice_Class> get copyWith => _$TaxChoice_ClassCopyWithImpl<TaxChoice_Class>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxChoice_Class&&(identical(other.id, id) || other.id == id));
}


@override
int get hashCode {
    return Object.hash(runtimeType,id);
}

@override
String toString() {
    return 'TaxChoice.class_(id: $id)';
}


}

/// @nodoc
abstract mixin class $TaxChoice_ClassCopyWith<$Res> implements $TaxChoiceCopyWith<$Res> {
  factory $TaxChoice_ClassCopyWith(TaxChoice_Class value, $Res Function(TaxChoice_Class) _then) = _$TaxChoice_ClassCopyWithImpl;
@useResult
$Res call({
 int id
});




}
/// @nodoc
class _$TaxChoice_ClassCopyWithImpl<$Res>
    implements $TaxChoice_ClassCopyWith<$Res> {
  _$TaxChoice_ClassCopyWithImpl(this._self, this._then);

  final TaxChoice_Class _self;
  final $Res Function(TaxChoice_Class) _then;

/// Create a copy of TaxChoice
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? id = null,}) {
  return _then(TaxChoice_Class(
id: null == id ? _self.id : id // ignore: cast_nullable_to_non_nullable
as int,
  ));
}


}

/// @nodoc


class TaxChoice_Untaxed extends TaxChoice {
  const TaxChoice_Untaxed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxChoice_Untaxed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxChoice.untaxed()';
}


}




/// @nodoc
mixin _$TaxSentReference {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxSentReference);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxSentReference()';
}


}

/// @nodoc
class $TaxSentReferenceCopyWith<$Res>  {
$TaxSentReferenceCopyWith(TaxSentReference _, $Res Function(TaxSentReference) __);
}


/// Adds pattern-matching-related methods to [TaxSentReference].
extension TaxSentReferencePatterns on TaxSentReference {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( TaxSentReference_NoEnvelope value)?  noEnvelope,TResult Function( TaxSentReference_Unavailable value)?  unavailable,TResult Function( TaxSentReference_Opened value)?  opened,required TResult orElse(),}){
final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope() when noEnvelope != null:
return noEnvelope(_that);case TaxSentReference_Unavailable() when unavailable != null:
return unavailable(_that);case TaxSentReference_Opened() when opened != null:
return opened(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( TaxSentReference_NoEnvelope value)  noEnvelope,required TResult Function( TaxSentReference_Unavailable value)  unavailable,required TResult Function( TaxSentReference_Opened value)  opened,}){
final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope():
return noEnvelope(_that);case TaxSentReference_Unavailable():
return unavailable(_that);case TaxSentReference_Opened():
return opened(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( TaxSentReference_NoEnvelope value)?  noEnvelope,TResult? Function( TaxSentReference_Unavailable value)?  unavailable,TResult? Function( TaxSentReference_Opened value)?  opened,}){
final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope() when noEnvelope != null:
return noEnvelope(_that);case TaxSentReference_Unavailable() when unavailable != null:
return unavailable(_that);case TaxSentReference_Opened() when opened != null:
return opened(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  noEnvelope,TResult Function()?  unavailable,TResult Function( InvoiceReference reference)?  opened,required TResult orElse(),}) {final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope() when noEnvelope != null:
return noEnvelope();case TaxSentReference_Unavailable() when unavailable != null:
return unavailable();case TaxSentReference_Opened() when opened != null:
return opened(_that.reference);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  noEnvelope,required TResult Function()  unavailable,required TResult Function( InvoiceReference reference)  opened,}) {final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope():
return noEnvelope();case TaxSentReference_Unavailable():
return unavailable();case TaxSentReference_Opened():
return opened(_that.reference);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  noEnvelope,TResult? Function()?  unavailable,TResult? Function( InvoiceReference reference)?  opened,}) {final _that = this;
switch (_that) {
case TaxSentReference_NoEnvelope() when noEnvelope != null:
return noEnvelope();case TaxSentReference_Unavailable() when unavailable != null:
return unavailable();case TaxSentReference_Opened() when opened != null:
return opened(_that.reference);case _:
  return null;

}
}

}

/// @nodoc


class TaxSentReference_NoEnvelope extends TaxSentReference {
  const TaxSentReference_NoEnvelope(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxSentReference_NoEnvelope);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxSentReference.noEnvelope()';
}


}




/// @nodoc


class TaxSentReference_Unavailable extends TaxSentReference {
  const TaxSentReference_Unavailable(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxSentReference_Unavailable);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'TaxSentReference.unavailable()';
}


}




/// @nodoc


class TaxSentReference_Opened extends TaxSentReference {
  const TaxSentReference_Opened({required this.reference}): super._();
  

 final  InvoiceReference reference;

/// Create a copy of TaxSentReference
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$TaxSentReference_OpenedCopyWith<TaxSentReference_Opened> get copyWith => _$TaxSentReference_OpenedCopyWithImpl<TaxSentReference_Opened>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is TaxSentReference_Opened&&(identical(other.reference, reference) || other.reference == reference));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reference);
}

@override
String toString() {
    return 'TaxSentReference.opened(reference: $reference)';
}


}

/// @nodoc
abstract mixin class $TaxSentReference_OpenedCopyWith<$Res> implements $TaxSentReferenceCopyWith<$Res> {
  factory $TaxSentReference_OpenedCopyWith(TaxSentReference_Opened value, $Res Function(TaxSentReference_Opened) _then) = _$TaxSentReference_OpenedCopyWithImpl;
@useResult
$Res call({
 InvoiceReference reference
});




}
/// @nodoc
class _$TaxSentReference_OpenedCopyWithImpl<$Res>
    implements $TaxSentReference_OpenedCopyWith<$Res> {
  _$TaxSentReference_OpenedCopyWithImpl(this._self, this._then);

  final TaxSentReference_Opened _self;
  final $Res Function(TaxSentReference_Opened) _then;

/// Create a copy of TaxSentReference
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reference = null,}) {
  return _then(TaxSentReference_Opened(
reference: null == reference ? _self.reference : reference // ignore: cast_nullable_to_non_nullable
as InvoiceReference,
  ));
}


}

// dart format on
