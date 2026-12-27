// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'pool_dedications.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ZetherAnonVersionUse {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonVersionUse);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonVersionUse()';
}


}

/// @nodoc
class $ZetherAnonVersionUseCopyWith<$Res>  {
$ZetherAnonVersionUseCopyWith(ZetherAnonVersionUse _, $Res Function(ZetherAnonVersionUse) __);
}


/// Adds pattern-matching-related methods to [ZetherAnonVersionUse].
extension ZetherAnonVersionUsePatterns on ZetherAnonVersionUse {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ZetherAnonVersionUse_Dedicated value)?  dedicated,TResult Function( ZetherAnonVersionUse_DedicatedElsewhere value)?  dedicatedElsewhere,TResult Function( ZetherAnonVersionUse_Shared value)?  shared,TResult Function( ZetherAnonVersionUse_Unconfirmed value)?  unconfirmed,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that);case ZetherAnonVersionUse_DedicatedElsewhere() when dedicatedElsewhere != null:
return dedicatedElsewhere(_that);case ZetherAnonVersionUse_Shared() when shared != null:
return shared(_that);case ZetherAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ZetherAnonVersionUse_Dedicated value)  dedicated,required TResult Function( ZetherAnonVersionUse_DedicatedElsewhere value)  dedicatedElsewhere,required TResult Function( ZetherAnonVersionUse_Shared value)  shared,required TResult Function( ZetherAnonVersionUse_Unconfirmed value)  unconfirmed,}){
final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated():
return dedicated(_that);case ZetherAnonVersionUse_DedicatedElsewhere():
return dedicatedElsewhere(_that);case ZetherAnonVersionUse_Shared():
return shared(_that);case ZetherAnonVersionUse_Unconfirmed():
return unconfirmed(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ZetherAnonVersionUse_Dedicated value)?  dedicated,TResult? Function( ZetherAnonVersionUse_DedicatedElsewhere value)?  dedicatedElsewhere,TResult? Function( ZetherAnonVersionUse_Shared value)?  shared,TResult? Function( ZetherAnonVersionUse_Unconfirmed value)?  unconfirmed,}){
final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that);case ZetherAnonVersionUse_DedicatedElsewhere() when dedicatedElsewhere != null:
return dedicatedElsewhere(_that);case ZetherAnonVersionUse_Shared() when shared != null:
return shared(_that);case ZetherAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String token,  BigInt? point,  Uint64List earlier)?  dedicated,TResult Function()?  dedicatedElsewhere,TResult Function()?  shared,TResult Function()?  unconfirmed,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that.token,_that.point,_that.earlier);case ZetherAnonVersionUse_DedicatedElsewhere() when dedicatedElsewhere != null:
return dedicatedElsewhere();case ZetherAnonVersionUse_Shared() when shared != null:
return shared();case ZetherAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed();case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String token,  BigInt? point,  Uint64List earlier)  dedicated,required TResult Function()  dedicatedElsewhere,required TResult Function()  shared,required TResult Function()  unconfirmed,}) {final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated():
return dedicated(_that.token,_that.point,_that.earlier);case ZetherAnonVersionUse_DedicatedElsewhere():
return dedicatedElsewhere();case ZetherAnonVersionUse_Shared():
return shared();case ZetherAnonVersionUse_Unconfirmed():
return unconfirmed();}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String token,  BigInt? point,  Uint64List earlier)?  dedicated,TResult? Function()?  dedicatedElsewhere,TResult? Function()?  shared,TResult? Function()?  unconfirmed,}) {final _that = this;
switch (_that) {
case ZetherAnonVersionUse_Dedicated() when dedicated != null:
return dedicated(_that.token,_that.point,_that.earlier);case ZetherAnonVersionUse_DedicatedElsewhere() when dedicatedElsewhere != null:
return dedicatedElsewhere();case ZetherAnonVersionUse_Shared() when shared != null:
return shared();case ZetherAnonVersionUse_Unconfirmed() when unconfirmed != null:
return unconfirmed();case _:
  return null;

}
}

}

/// @nodoc


class ZetherAnonVersionUse_Dedicated extends ZetherAnonVersionUse {
  const ZetherAnonVersionUse_Dedicated({required this.token, this.point, required this.earlier}): super._();
  

 final  String token;
 final  BigInt? point;
 final  Uint64List earlier;

/// Create a copy of ZetherAnonVersionUse
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ZetherAnonVersionUse_DedicatedCopyWith<ZetherAnonVersionUse_Dedicated> get copyWith => _$ZetherAnonVersionUse_DedicatedCopyWithImpl<ZetherAnonVersionUse_Dedicated>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonVersionUse_Dedicated&&(identical(other.token, token) || other.token == token)&&(identical(other.point, point) || other.point == point)&&const DeepCollectionEquality().equals(other.earlier, earlier));
}


@override
int get hashCode {
    return Object.hash(runtimeType,token,point,const DeepCollectionEquality().hash(earlier));
}

@override
String toString() {
    return 'ZetherAnonVersionUse.dedicated(token: $token, point: $point, earlier: $earlier)';
}


}

/// @nodoc
abstract mixin class $ZetherAnonVersionUse_DedicatedCopyWith<$Res> implements $ZetherAnonVersionUseCopyWith<$Res> {
  factory $ZetherAnonVersionUse_DedicatedCopyWith(ZetherAnonVersionUse_Dedicated value, $Res Function(ZetherAnonVersionUse_Dedicated) _then) = _$ZetherAnonVersionUse_DedicatedCopyWithImpl;
@useResult
$Res call({
 String token, BigInt? point, Uint64List earlier
});




}
/// @nodoc
class _$ZetherAnonVersionUse_DedicatedCopyWithImpl<$Res>
    implements $ZetherAnonVersionUse_DedicatedCopyWith<$Res> {
  _$ZetherAnonVersionUse_DedicatedCopyWithImpl(this._self, this._then);

  final ZetherAnonVersionUse_Dedicated _self;
  final $Res Function(ZetherAnonVersionUse_Dedicated) _then;

/// Create a copy of ZetherAnonVersionUse
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? token = null,Object? point = freezed,Object? earlier = null,}) {
  return _then(ZetherAnonVersionUse_Dedicated(
token: null == token ? _self.token : token // ignore: cast_nullable_to_non_nullable
as String,point: freezed == point ? _self.point : point // ignore: cast_nullable_to_non_nullable
as BigInt?,earlier: null == earlier ? _self.earlier : earlier // ignore: cast_nullable_to_non_nullable
as Uint64List,
  ));
}


}

/// @nodoc


class ZetherAnonVersionUse_DedicatedElsewhere extends ZetherAnonVersionUse {
  const ZetherAnonVersionUse_DedicatedElsewhere(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonVersionUse_DedicatedElsewhere);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonVersionUse.dedicatedElsewhere()';
}


}




/// @nodoc


class ZetherAnonVersionUse_Shared extends ZetherAnonVersionUse {
  const ZetherAnonVersionUse_Shared(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonVersionUse_Shared);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonVersionUse.shared()';
}


}




/// @nodoc


class ZetherAnonVersionUse_Unconfirmed extends ZetherAnonVersionUse {
  const ZetherAnonVersionUse_Unconfirmed(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ZetherAnonVersionUse_Unconfirmed);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ZetherAnonVersionUse.unconfirmed()';
}


}




// dart format on
