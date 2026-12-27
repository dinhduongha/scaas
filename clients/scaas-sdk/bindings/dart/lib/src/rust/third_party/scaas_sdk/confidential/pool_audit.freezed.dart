// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'pool_audit.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ZetherAnonAuditAmount {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditAmount()';
}


}

/// @nodoc
class $ZetherAnonAuditAmountCopyWith<$Res>  {
$ZetherAnonAuditAmountCopyWith(ZetherAnonAuditAmount _, $Res Function(ZetherAnonAuditAmount) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonAuditAmount].
extension ZetherAnonAuditAmountPatterns on ZetherAnonAuditAmount {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonAuditAmount_Public value)?  public,TResult Function( ZetherAnonAuditAmount_Value value)?  value,TResult Function( ZetherAnonAuditAmount_Absent value)?  absent,TResult Function( ZetherAnonAuditAmount_Taxed value)?  taxed,TResult Function( ZetherAnonAuditAmount_AboveBound value)?  aboveBound,TResult Function( ZetherAnonAuditAmount_Refused value)?  refused,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public() when public != null:
return public(_that);case ZetherAnonAuditAmount_Value() when value != null:
return value(_that);case ZetherAnonAuditAmount_Absent() when absent != null:
return absent(_that);case ZetherAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that);case ZetherAnonAuditAmount_AboveBound() when aboveBound != null:
return aboveBound(_that);case ZetherAnonAuditAmount_Refused() when refused != null:
return refused(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonAuditAmount_Public value)  public,required TResult Function( ZetherAnonAuditAmount_Value value)  value,required TResult Function( ZetherAnonAuditAmount_Absent value)  absent,required TResult Function( ZetherAnonAuditAmount_Taxed value)  taxed,required TResult Function( ZetherAnonAuditAmount_AboveBound value)  aboveBound,required TResult Function( ZetherAnonAuditAmount_Refused value)  refused,}){
final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public():
return public(_that);case ZetherAnonAuditAmount_Value():
return value(_that);case ZetherAnonAuditAmount_Absent():
return absent(_that);case ZetherAnonAuditAmount_Taxed():
return taxed(_that);case ZetherAnonAuditAmount_AboveBound():
return aboveBound(_that);case ZetherAnonAuditAmount_Refused():
return refused(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonAuditAmount_Public value)?  public,TResult? Function( ZetherAnonAuditAmount_Value value)?  value,TResult? Function( ZetherAnonAuditAmount_Absent value)?  absent,TResult? Function( ZetherAnonAuditAmount_Taxed value)?  taxed,TResult? Function( ZetherAnonAuditAmount_AboveBound value)?  aboveBound,TResult? Function( ZetherAnonAuditAmount_Refused value)?  refused,}){
final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public() when public != null:
return public(_that);case ZetherAnonAuditAmount_Value() when value != null:
return value(_that);case ZetherAnonAuditAmount_Absent() when absent != null:
return absent(_that);case ZetherAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that);case ZetherAnonAuditAmount_AboveBound() when aboveBound != null:
return aboveBound(_that);case ZetherAnonAuditAmount_Refused() when refused != null:
return refused(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String amount)?  public,TResult Function( String amount)?  value,TResult Function()?  absent,TResult Function( List<ZetherAnonAuditLeg> legs)?  taxed,TResult Function()?  aboveBound,TResult Function()?  refused,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public() when public != null:
return public(_that.amount);case ZetherAnonAuditAmount_Value() when value != null:
return value(_that.amount);case ZetherAnonAuditAmount_Absent() when absent != null:
return absent();case ZetherAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that.legs);case ZetherAnonAuditAmount_AboveBound() when aboveBound != null:
return aboveBound();case ZetherAnonAuditAmount_Refused() when refused != null:
return refused();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String amount)  public,required TResult Function( String amount)  value,required TResult Function()  absent,required TResult Function( List<ZetherAnonAuditLeg> legs)  taxed,required TResult Function()  aboveBound,required TResult Function()  refused,}) {final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public():
return public(_that.amount);case ZetherAnonAuditAmount_Value():
return value(_that.amount);case ZetherAnonAuditAmount_Absent():
return absent();case ZetherAnonAuditAmount_Taxed():
return taxed(_that.legs);case ZetherAnonAuditAmount_AboveBound():
return aboveBound();case ZetherAnonAuditAmount_Refused():
return refused();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String amount)?  public,TResult? Function( String amount)?  value,TResult? Function()?  absent,TResult? Function( List<ZetherAnonAuditLeg> legs)?  taxed,TResult? Function()?  aboveBound,TResult? Function()?  refused,}) {final _that = this;
switch (_that) {
case ZetherAnonAuditAmount_Public() when public != null:
return public(_that.amount);case ZetherAnonAuditAmount_Value() when value != null:
return value(_that.amount);case ZetherAnonAuditAmount_Absent() when absent != null:
return absent();case ZetherAnonAuditAmount_Taxed() when taxed != null:
return taxed(_that.legs);case ZetherAnonAuditAmount_AboveBound() when aboveBound != null:
return aboveBound();case ZetherAnonAuditAmount_Refused() when refused != null:
return refused();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonAuditAmount_Public extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_Public({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAuditAmount_PublicCopyWith<ZetherAnonAuditAmount_Public> get copyWith => _$ZetherAnonAuditAmount_PublicCopyWithImpl<ZetherAnonAuditAmount_Public>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_Public&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'ZetherAnonAuditAmount.public(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAuditAmount_PublicCopyWith<$Res> implements $ZetherAnonAuditAmountCopyWith<$Res> {
  factory $ZetherAnonAuditAmount_PublicCopyWith(ZetherAnonAuditAmount_Public value, $Res Function(ZetherAnonAuditAmount_Public) _then) = _$ZetherAnonAuditAmount_PublicCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$ZetherAnonAuditAmount_PublicCopyWithImpl<$Res>
    implements $ZetherAnonAuditAmount_PublicCopyWith<$Res> {
  _$ZetherAnonAuditAmount_PublicCopyWithImpl(this._self, this._then);

  final ZetherAnonAuditAmount_Public _self;
  final $Res Function(ZetherAnonAuditAmount_Public) _then;

/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(ZetherAnonAuditAmount_Public(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAnonAuditAmount_Value extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_Value({required this.amount}): super._();
  

 final  String amount;

/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAuditAmount_ValueCopyWith<ZetherAnonAuditAmount_Value> get copyWith => _$ZetherAnonAuditAmount_ValueCopyWithImpl<ZetherAnonAuditAmount_Value>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_Value&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,amount);
}

@override
String toString() {
    return 'ZetherAnonAuditAmount.value(amount: $amount)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAuditAmount_ValueCopyWith<$Res> implements $ZetherAnonAuditAmountCopyWith<$Res> {
  factory $ZetherAnonAuditAmount_ValueCopyWith(ZetherAnonAuditAmount_Value value, $Res Function(ZetherAnonAuditAmount_Value) _then) = _$ZetherAnonAuditAmount_ValueCopyWithImpl;
@useResult
$Res call({
 String amount
});




}
/// @nodoc
class _$ZetherAnonAuditAmount_ValueCopyWithImpl<$Res>
    implements $ZetherAnonAuditAmount_ValueCopyWith<$Res> {
  _$ZetherAnonAuditAmount_ValueCopyWithImpl(this._self, this._then);

  final ZetherAnonAuditAmount_Value _self;
  final $Res Function(ZetherAnonAuditAmount_Value) _then;

/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? amount = null,}) {
  return _then(ZetherAnonAuditAmount_Value(
amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAnonAuditAmount_Absent extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_Absent(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_Absent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditAmount.absent()';
}


}




/// @nodoc


class ZetherAnonAuditAmount_Taxed extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_Taxed({required  List<ZetherAnonAuditLeg> legs}): _legs = legs,super._();
  

 final  List<ZetherAnonAuditLeg> _legs;
 List<ZetherAnonAuditLeg> get legs {
  if (_legs is EqualUnmodifiableListView) return _legs;
  // ignore: implicit_dynamic_type
  return EqualUnmodifiableListView(_legs);
}


/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAuditAmount_TaxedCopyWith<ZetherAnonAuditAmount_Taxed> get copyWith => _$ZetherAnonAuditAmount_TaxedCopyWithImpl<ZetherAnonAuditAmount_Taxed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_Taxed&&const DeepCollectionEquality().equals(other.legs, _legs));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(_legs));
}

@override
String toString() {
    return 'ZetherAnonAuditAmount.taxed(legs: $legs)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAuditAmount_TaxedCopyWith<$Res> implements $ZetherAnonAuditAmountCopyWith<$Res> {
  factory $ZetherAnonAuditAmount_TaxedCopyWith(ZetherAnonAuditAmount_Taxed value, $Res Function(ZetherAnonAuditAmount_Taxed) _then) = _$ZetherAnonAuditAmount_TaxedCopyWithImpl;
@useResult
$Res call({
 List<ZetherAnonAuditLeg> legs
});




}
/// @nodoc
class _$ZetherAnonAuditAmount_TaxedCopyWithImpl<$Res>
    implements $ZetherAnonAuditAmount_TaxedCopyWith<$Res> {
  _$ZetherAnonAuditAmount_TaxedCopyWithImpl(this._self, this._then);

  final ZetherAnonAuditAmount_Taxed _self;
  final $Res Function(ZetherAnonAuditAmount_Taxed) _then;

/// Create a copy of ZetherAnonAuditAmount
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? legs = null,}) {
  return _then(ZetherAnonAuditAmount_Taxed(
legs: null == legs ? _self._legs : legs // ignore: cast_nullable_to_non_nullable
as List<ZetherAnonAuditLeg>,
  ));
}


}

/// @nodoc


class ZetherAnonAuditAmount_AboveBound extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_AboveBound(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_AboveBound);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditAmount.aboveBound()';
}


}




/// @nodoc


class ZetherAnonAuditAmount_Refused extends ZetherAnonAuditAmount {
  const ZetherAnonAuditAmount_Refused(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditAmount_Refused);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditAmount.refused()';
}


}




/// @nodoc
mixin _$ZetherAnonAuditLink {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditLink);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditLink()';
}


}

/// @nodoc
class $ZetherAnonAuditLinkCopyWith<$Res>  {
$ZetherAnonAuditLinkCopyWith(ZetherAnonAuditLink _, $Res Function(ZetherAnonAuditLink) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonAuditLink].
extension ZetherAnonAuditLinkPatterns on ZetherAnonAuditLink {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonAuditLink_Label value)?  label,TResult Function( ZetherAnonAuditLink_Unlisted value)?  unlisted,TResult Function( ZetherAnonAuditLink_Absent value)?  absent,TResult Function( ZetherAnonAuditLink_Refused value)?  refused,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label() when label != null:
return label(_that);case ZetherAnonAuditLink_Unlisted() when unlisted != null:
return unlisted(_that);case ZetherAnonAuditLink_Absent() when absent != null:
return absent(_that);case ZetherAnonAuditLink_Refused() when refused != null:
return refused(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonAuditLink_Label value)  label,required TResult Function( ZetherAnonAuditLink_Unlisted value)  unlisted,required TResult Function( ZetherAnonAuditLink_Absent value)  absent,required TResult Function( ZetherAnonAuditLink_Refused value)  refused,}){
final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label():
return label(_that);case ZetherAnonAuditLink_Unlisted():
return unlisted(_that);case ZetherAnonAuditLink_Absent():
return absent(_that);case ZetherAnonAuditLink_Refused():
return refused(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonAuditLink_Label value)?  label,TResult? Function( ZetherAnonAuditLink_Unlisted value)?  unlisted,TResult? Function( ZetherAnonAuditLink_Absent value)?  absent,TResult? Function( ZetherAnonAuditLink_Refused value)?  refused,}){
final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label() when label != null:
return label(_that);case ZetherAnonAuditLink_Unlisted() when unlisted != null:
return unlisted(_that);case ZetherAnonAuditLink_Absent() when absent != null:
return absent(_that);case ZetherAnonAuditLink_Refused() when refused != null:
return refused(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String label)?  label,TResult Function()?  unlisted,TResult Function()?  absent,TResult Function()?  refused,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label() when label != null:
return label(_that.label);case ZetherAnonAuditLink_Unlisted() when unlisted != null:
return unlisted();case ZetherAnonAuditLink_Absent() when absent != null:
return absent();case ZetherAnonAuditLink_Refused() when refused != null:
return refused();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String label)  label,required TResult Function()  unlisted,required TResult Function()  absent,required TResult Function()  refused,}) {final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label():
return label(_that.label);case ZetherAnonAuditLink_Unlisted():
return unlisted();case ZetherAnonAuditLink_Absent():
return absent();case ZetherAnonAuditLink_Refused():
return refused();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String label)?  label,TResult? Function()?  unlisted,TResult? Function()?  absent,TResult? Function()?  refused,}) {final _that = this;
switch (_that) {
case ZetherAnonAuditLink_Label() when label != null:
return label(_that.label);case ZetherAnonAuditLink_Unlisted() when unlisted != null:
return unlisted();case ZetherAnonAuditLink_Absent() when absent != null:
return absent();case ZetherAnonAuditLink_Refused() when refused != null:
return refused();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonAuditLink_Label extends ZetherAnonAuditLink {
  const ZetherAnonAuditLink_Label({required this.label}): super._();
  

 final  String label;

/// Create a copy of ZetherAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonAuditLink_LabelCopyWith<ZetherAnonAuditLink_Label> get copyWith => _$ZetherAnonAuditLink_LabelCopyWithImpl<ZetherAnonAuditLink_Label>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditLink_Label&&(identical(other.label, label) || other.label == label));
}


@override
int get hashCode {
    return Object.hash(runtimeType,label);
}

@override
String toString() {
    return 'ZetherAnonAuditLink.label(label: $label)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonAuditLink_LabelCopyWith<$Res> implements $ZetherAnonAuditLinkCopyWith<$Res> {
  factory $ZetherAnonAuditLink_LabelCopyWith(ZetherAnonAuditLink_Label value, $Res Function(ZetherAnonAuditLink_Label) _then) = _$ZetherAnonAuditLink_LabelCopyWithImpl;
@useResult
$Res call({
 String label
});




}
/// @nodoc
class _$ZetherAnonAuditLink_LabelCopyWithImpl<$Res>
    implements $ZetherAnonAuditLink_LabelCopyWith<$Res> {
  _$ZetherAnonAuditLink_LabelCopyWithImpl(this._self, this._then);

  final ZetherAnonAuditLink_Label _self;
  final $Res Function(ZetherAnonAuditLink_Label) _then;

/// Create a copy of ZetherAnonAuditLink
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? label = null,}) {
  return _then(ZetherAnonAuditLink_Label(
label: null == label ? _self.label : label // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ZetherAnonAuditLink_Unlisted extends ZetherAnonAuditLink {
  const ZetherAnonAuditLink_Unlisted(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditLink_Unlisted);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditLink.unlisted()';
}


}




/// @nodoc


class ZetherAnonAuditLink_Absent extends ZetherAnonAuditLink {
  const ZetherAnonAuditLink_Absent(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditLink_Absent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditLink.absent()';
}


}




/// @nodoc


class ZetherAnonAuditLink_Refused extends ZetherAnonAuditLink {
  const ZetherAnonAuditLink_Refused(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonAuditLink_Refused);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonAuditLink.refused()';
}


}




// dart format on
