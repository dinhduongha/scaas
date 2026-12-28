// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'pool_notes.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ZetherAnonAmount {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAmount);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAmount()';
}


}

/// @nodoc
class $ZetherAnonAmountCopyWith<$Res>  {
$ZetherAnonAmountCopyWith(ZetherAnonAmount _, $Res Function(ZetherAnonAmount) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonAmount].
extension ZetherAnonAmountPatterns on ZetherAnonAmount {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonAmount_Value value)?  value,TResult Function( ZetherAnonAmount_Unknown value)?  unknown,TResult Function( ZetherAnonAmount_AboveBound value)?  aboveBound,TResult Function( ZetherAnonAmount_Unverified value)?  unverified,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonAmount_Value() when value != null:
return value(_that);case ZetherAnonAmount_Unknown() when unknown != null:
return unknown(_that);case ZetherAnonAmount_AboveBound() when aboveBound != null:
return aboveBound(_that);case ZetherAnonAmount_Unverified() when unverified != null:
return unverified(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonAmount_Value value)  value,required TResult Function( ZetherAnonAmount_Unknown value)  unknown,required TResult Function( ZetherAnonAmount_AboveBound value)  aboveBound,required TResult Function( ZetherAnonAmount_Unverified value)  unverified,}){
final _that = this;
switch (_that) {
case ZetherAnonAmount_Value():
return value(_that);case ZetherAnonAmount_Unknown():
return unknown(_that);case ZetherAnonAmount_AboveBound():
return aboveBound(_that);case ZetherAnonAmount_Unverified():
return unverified(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonAmount_Value value)?  value,TResult? Function( ZetherAnonAmount_Unknown value)?  unknown,TResult? Function( ZetherAnonAmount_AboveBound value)?  aboveBound,TResult? Function( ZetherAnonAmount_Unverified value)?  unverified,}){
final _that = this;
switch (_that) {
case ZetherAnonAmount_Value() when value != null:
return value(_that);case ZetherAnonAmount_Unknown() when unknown != null:
return unknown(_that);case ZetherAnonAmount_AboveBound() when aboveBound != null:
return aboveBound(_that);case ZetherAnonAmount_Unverified() when unverified != null:
return unverified(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String amount)?  value,TResult Function()?  unknown,TResult Function()?  aboveBound,TResult Function( String amount)?  unverified,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonAmount_Value() when value != null:
return value(_that.amount);case ZetherAnonAmount_Unknown() when unknown != null:
return unknown();case ZetherAnonAmount_AboveBound() when aboveBound != null:
return aboveBound();case ZetherAnonAmount_Unverified() when unverified != null:
return unverified(_that.amount);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String amount)  value,required TResult Function()  unknown,required TResult Function()  aboveBound,required TResult Function( String amount)  unverified,}) {final _that = this;
switch (_that) {
case ZetherAnonAmount_Value():
return value(_that.amount);case ZetherAnonAmount_Unknown():
return unknown();case ZetherAnonAmount_AboveBound():
return aboveBound();case ZetherAnonAmount_Unverified():
return unverified(_that.amount);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String amount)?  value,TResult? Function()?  unknown,TResult? Function()?  aboveBound,TResult? Function( String amount)?  unverified,}) {final _that = this;
switch (_that) {
case ZetherAnonAmount_Value() when value != null:
return value(_that.amount);case ZetherAnonAmount_Unknown() when unknown != null:
return unknown();case ZetherAnonAmount_AboveBound() when aboveBound != null:
return aboveBound();case ZetherAnonAmount_Unverified() when unverified != null:
return unverified(_that.amount);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonAmount_Value extends ZetherAnonAmount {
  const ZetherAnonAmount_Value({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of ZetherAnonAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAmount_ValueCopyWith<ZetherAnonAmount_Value> get copyWith => _$ZetherAnonAmount_ValueCopyWithImpl<ZetherAnonAmount_Value>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAmount_Value&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'ZetherAnonAmount.value(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAmount_ValueCopyWith<$Res> implements $ZetherAnonAmountCopyWith<$Res> {
  factory $ZetherAnonAmount_ValueCopyWith(ZetherAnonAmount_Value value, $Res Function(ZetherAnonAmount_Value) _then) = _$ZetherAnonAmount_ValueCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$ZetherAnonAmount_ValueCopyWithImpl<$Res>
    implements $ZetherAnonAmount_ValueCopyWith<$Res> {
  _$ZetherAnonAmount_ValueCopyWithImpl(this._self, this._then);

  final ZetherAnonAmount_Value _self;
  final $Res Function(ZetherAnonAmount_Value) _then;

/// Create a copy of ZetherAnonAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(ZetherAnonAmount_Value(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAnonAmount_Unknown extends ZetherAnonAmount {
  const ZetherAnonAmount_Unknown(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAmount_Unknown);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAmount.unknown()';
}


}




/// @nodoc


class ZetherAnonAmount_AboveBound extends ZetherAnonAmount {
  const ZetherAnonAmount_AboveBound(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAmount_AboveBound);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAmount.aboveBound()';
}


}




/// @nodoc


class ZetherAnonAmount_Unverified extends ZetherAnonAmount {
  const ZetherAnonAmount_Unverified({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of ZetherAnonAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAmount_UnverifiedCopyWith<ZetherAnonAmount_Unverified> get copyWith => _$ZetherAnonAmount_UnverifiedCopyWithImpl<ZetherAnonAmount_Unverified>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAmount_Unverified&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'ZetherAnonAmount.unverified(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAmount_UnverifiedCopyWith<$Res> implements $ZetherAnonAmountCopyWith<$Res> {
  factory $ZetherAnonAmount_UnverifiedCopyWith(ZetherAnonAmount_Unverified value, $Res Function(ZetherAnonAmount_Unverified) _then) = _$ZetherAnonAmount_UnverifiedCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$ZetherAnonAmount_UnverifiedCopyWithImpl<$Res>
    implements $ZetherAnonAmount_UnverifiedCopyWith<$Res> {
  _$ZetherAnonAmount_UnverifiedCopyWithImpl(this._self, this._then);

  final ZetherAnonAmount_Unverified _self;
  final $Res Function(ZetherAnonAmount_Unverified) _then;

/// Create a copy of ZetherAnonAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(ZetherAnonAmount_Unverified(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$ZetherAnonNoteRef {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonNoteRef);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonNoteRef()';
}


}

/// @nodoc
class $ZetherAnonNoteRefCopyWith<$Res>  {
$ZetherAnonNoteRefCopyWith(ZetherAnonNoteRef _, $Res Function(ZetherAnonNoteRef) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonNoteRef].
extension ZetherAnonNoteRefPatterns on ZetherAnonNoteRef {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonNoteRef_Root value)?  root,TResult Function( ZetherAnonNoteRef_Label value)?  label,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root() when root != null:
return root(_that);case ZetherAnonNoteRef_Label() when label != null:
return label(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonNoteRef_Root value)  root,required TResult Function( ZetherAnonNoteRef_Label value)  label,}){
final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root():
return root(_that);case ZetherAnonNoteRef_Label():
return label(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonNoteRef_Root value)?  root,TResult? Function( ZetherAnonNoteRef_Label value)?  label,}){
final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root() when root != null:
return root(_that);case ZetherAnonNoteRef_Label() when label != null:
return label(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( BigInt root)?  root,TResult Function( String label)?  label,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root() when root != null:
return root(_that.root);case ZetherAnonNoteRef_Label() when label != null:
return label(_that.label);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( BigInt root)  root,required TResult Function( String label)  label,}) {final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root():
return root(_that.root);case ZetherAnonNoteRef_Label():
return label(_that.label);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( BigInt root)?  root,TResult? Function( String label)?  label,}) {final _that = this;
switch (_that) {
case ZetherAnonNoteRef_Root() when root != null:
return root(_that.root);case ZetherAnonNoteRef_Label() when label != null:
return label(_that.label);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonNoteRef_Root extends ZetherAnonNoteRef {
  const ZetherAnonNoteRef_Root({required this.root}): super._();
  

 final  BigInt root;

/// Create a copy of ZetherAnonNoteRef
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonNoteRef_RootCopyWith<ZetherAnonNoteRef_Root> get copyWith => _$ZetherAnonNoteRef_RootCopyWithImpl<ZetherAnonNoteRef_Root>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonNoteRef_Root&&(identical(other.root, root) || other.root == root));
}


@override
int get hashCode {
    return Object.hash(runtimeType,root);
}

@override
String toString() {
    return 'ZetherAnonNoteRef.root(root: $root)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonNoteRef_RootCopyWith<$Res> implements $ZetherAnonNoteRefCopyWith<$Res> {
  factory $ZetherAnonNoteRef_RootCopyWith(ZetherAnonNoteRef_Root value, $Res Function(ZetherAnonNoteRef_Root) _then) = _$ZetherAnonNoteRef_RootCopyWithImpl;
@useResult
$Res call({
 BigInt root
});




}
/// @nodoc
class _$ZetherAnonNoteRef_RootCopyWithImpl<$Res>
    implements $ZetherAnonNoteRef_RootCopyWith<$Res> {
  _$ZetherAnonNoteRef_RootCopyWithImpl(this._self, this._then);

  final ZetherAnonNoteRef_Root _self;
  final $Res Function(ZetherAnonNoteRef_Root) _then;

/// Create a copy of ZetherAnonNoteRef
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? root = null,}) {
  return _then(ZetherAnonNoteRef_Root(
root: null == root ? _self.root : root // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class ZetherAnonNoteRef_Label extends ZetherAnonNoteRef {
  const ZetherAnonNoteRef_Label({required this.label}): super._();
  

 final  String label;

/// Create a copy of ZetherAnonNoteRef
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonNoteRef_LabelCopyWith<ZetherAnonNoteRef_Label> get copyWith => _$ZetherAnonNoteRef_LabelCopyWithImpl<ZetherAnonNoteRef_Label>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonNoteRef_Label&&(identical(other.label, label) || other.label == label));
}


@override
int get hashCode {
    return Object.hash(runtimeType,label);
}

@override
String toString() {
    return 'ZetherAnonNoteRef.label(label: $label)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonNoteRef_LabelCopyWith<$Res> implements $ZetherAnonNoteRefCopyWith<$Res> {
  factory $ZetherAnonNoteRef_LabelCopyWith(ZetherAnonNoteRef_Label value, $Res Function(ZetherAnonNoteRef_Label) _then) = _$ZetherAnonNoteRef_LabelCopyWithImpl;
@useResult
$Res call({
 String label
});




}
/// @nodoc
class _$ZetherAnonNoteRef_LabelCopyWithImpl<$Res>
    implements $ZetherAnonNoteRef_LabelCopyWith<$Res> {
  _$ZetherAnonNoteRef_LabelCopyWithImpl(this._self, this._then);

  final ZetherAnonNoteRef_Label _self;
  final $Res Function(ZetherAnonNoteRef_Label) _then;

/// Create a copy of ZetherAnonNoteRef
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? label = null,}) {
  return _then(ZetherAnonNoteRef_Label(
label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$ZetherAnonTaxReference {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonTaxReference);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonTaxReference()';
}


}

/// @nodoc
class $ZetherAnonTaxReferenceCopyWith<$Res>  {
$ZetherAnonTaxReferenceCopyWith(ZetherAnonTaxReference _, $Res Function(ZetherAnonTaxReference) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonTaxReference].
extension ZetherAnonTaxReferencePatterns on ZetherAnonTaxReference {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonTaxReference_NoEnvelope value)?  noEnvelope,TResult Function( ZetherAnonTaxReference_Unavailable value)?  unavailable,TResult Function( ZetherAnonTaxReference_Opened value)?  opened,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonTaxReference_NoEnvelope() when noEnvelope != null:
return noEnvelope(_that);case ZetherAnonTaxReference_Unavailable() when unavailable != null:
return unavailable(_that);case ZetherAnonTaxReference_Opened() when opened != null:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonTaxReference_NoEnvelope value)  noEnvelope,required TResult Function( ZetherAnonTaxReference_Unavailable value)  unavailable,required TResult Function( ZetherAnonTaxReference_Opened value)  opened,}){
final _that = this;
switch (_that) {
case ZetherAnonTaxReference_NoEnvelope():
return noEnvelope(_that);case ZetherAnonTaxReference_Unavailable():
return unavailable(_that);case ZetherAnonTaxReference_Opened():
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonTaxReference_NoEnvelope value)?  noEnvelope,TResult? Function( ZetherAnonTaxReference_Unavailable value)?  unavailable,TResult? Function( ZetherAnonTaxReference_Opened value)?  opened,}){
final _that = this;
switch (_that) {
case ZetherAnonTaxReference_NoEnvelope() when noEnvelope != null:
return noEnvelope(_that);case ZetherAnonTaxReference_Unavailable() when unavailable != null:
return unavailable(_that);case ZetherAnonTaxReference_Opened() when opened != null:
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
case ZetherAnonTaxReference_NoEnvelope() when noEnvelope != null:
return noEnvelope();case ZetherAnonTaxReference_Unavailable() when unavailable != null:
return unavailable();case ZetherAnonTaxReference_Opened() when opened != null:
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
case ZetherAnonTaxReference_NoEnvelope():
return noEnvelope();case ZetherAnonTaxReference_Unavailable():
return unavailable();case ZetherAnonTaxReference_Opened():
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
case ZetherAnonTaxReference_NoEnvelope() when noEnvelope != null:
return noEnvelope();case ZetherAnonTaxReference_Unavailable() when unavailable != null:
return unavailable();case ZetherAnonTaxReference_Opened() when opened != null:
return opened(_that.reference);case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonTaxReference_NoEnvelope extends ZetherAnonTaxReference {
  const ZetherAnonTaxReference_NoEnvelope(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonTaxReference_NoEnvelope);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonTaxReference.noEnvelope()';
}


}




/// @nodoc


class ZetherAnonTaxReference_Unavailable extends ZetherAnonTaxReference {
  const ZetherAnonTaxReference_Unavailable(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonTaxReference_Unavailable);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonTaxReference.unavailable()';
}


}




/// @nodoc


class ZetherAnonTaxReference_Opened extends ZetherAnonTaxReference {
  const ZetherAnonTaxReference_Opened({required this.reference}): super._();
  

 final  InvoiceReference reference;

/// Create a copy of ZetherAnonTaxReference
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonTaxReference_OpenedCopyWith<ZetherAnonTaxReference_Opened> get copyWith => _$ZetherAnonTaxReference_OpenedCopyWithImpl<ZetherAnonTaxReference_Opened>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonTaxReference_Opened&&(identical(other.reference, reference) || other.reference == reference));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reference);
}

@override
String toString() {
    return 'ZetherAnonTaxReference.opened(reference: $reference)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonTaxReference_OpenedCopyWith<$Res> implements $ZetherAnonTaxReferenceCopyWith<$Res> {
  factory $ZetherAnonTaxReference_OpenedCopyWith(ZetherAnonTaxReference_Opened value, $Res Function(ZetherAnonTaxReference_Opened) _then) = _$ZetherAnonTaxReference_OpenedCopyWithImpl;
@useResult
$Res call({
 InvoiceReference reference
});




}
/// @nodoc
class _$ZetherAnonTaxReference_OpenedCopyWithImpl<$Res>
    implements $ZetherAnonTaxReference_OpenedCopyWith<$Res> {
  _$ZetherAnonTaxReference_OpenedCopyWithImpl(this._self, this._then);

  final ZetherAnonTaxReference_Opened _self;
  final $Res Function(ZetherAnonTaxReference_Opened) _then;

/// Create a copy of ZetherAnonTaxReference
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reference = null,}) {
  return _then(ZetherAnonTaxReference_Opened(
reference: null == reference ? _self.reference : reference // ignore: cast_nullable_to_non_nullable
as InvoiceReference,
  ));
}


}

// dart format on
